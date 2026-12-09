package processhost

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// BarrierUnverifiedExitGraceMs prevents an unverifiable, silent tree from
// leaving barrier callers pending forever.
const BarrierUnverifiedExitGraceMs = 10_000

// RunProcess executes a child and returns its outcome. Nonzero exits resolve;
// spawn errors reject. Tail capture preserves final diagnostics.
func RunProcess(spec ProcessSpec, capture ...OutputCapture) (ProcessResult, error) {
	mode := defaultCapture(capture)
	if spec.Context != nil && spec.Context.Err() != nil {
		if spec.OnChildTerminated != nil {
			spec.OnChildTerminated()
		}
		return ProcessResult{}, nil
	}
	loop := &runLoop{
		spec:     spec,
		capture:  mode,
		events:   make(chan any, 64),
		done:     make(chan struct{}),
		reporter: NewChildTerminationReporter(spec.OnChildTerminated),
	}
	if err := loop.start(); err != nil {
		loop.reporter.Report()
		return ProcessResult{}, err
	}
	loop.run()
	return loop.result, loop.err
}

type groupTermination interface {
	stop() (bool, error)
	close()
}

type posixGroupTermination struct {
	group *PosixGroupTermination
}

func (g posixGroupTermination) stop() (bool, error) { return g.group.Stop(), nil }
func (g posixGroupTermination) close()              { g.group.Close() }

type ownedGroupTermination struct {
	group *OwnedGroup
}

func (g ownedGroupTermination) stop() (bool, error) {
	if g.group.Stop == nil {
		return false, nil
	}
	return g.group.Stop()
}

func (g ownedGroupTermination) close() {
	if g.group.Close != nil {
		g.group.Close()
	}
}

type runLoop struct {
	spec    ProcessSpec
	capture OutputCapture
	events  chan any
	done    chan struct{}

	child       *Child
	cmd         *exec.Cmd
	launched    *LaunchedProcess
	reporter    *ChildTerminationReporter
	stdout      *OutputSink
	stderr      *OutputSink
	nativeGroup groupTermination

	// Settled fields are written before done closes.
	result ProcessResult
	err    error

	settled  bool
	timedOut bool

	barrierStopping            bool
	barrierAttemptComplete     bool
	barrierTerminationVerified bool
	rootExitedBeforeBarrier    bool
	deferredExit               *exitObservation
	deferredClose              *exitObservation
	deferredError              error

	initialBarrier *barrierPromise

	awaitingPid           bool
	stopDeferred          bool
	windowsTrackedWatched bool

	timeoutTimer         *time.Timer
	graceTimer           *time.Timer
	barrierDeadlineTimer *time.Timer
}

type exitObservation struct {
	code   *int
	signal string
}

type barrierPromise struct {
	done   chan struct{}
	result bool
}

// barrierVerification mirrors the TypeScript grace rule: POSIX trusts only the
// forced tree termination, Windows accepts either the initial signal or force.
func barrierVerification(platform string, initial, force bool) bool {
	if platform == "win32" {
		return initial || force
	}
	return force
}

// barrierIsCustom reports whether the barrier carries object hooks rather than
// being the true/simple form.
func barrierIsCustom(barrier *TerminationBarrier) bool {
	return barrier != nil && (barrier.Signal != nil || barrier.Force != nil || barrier.ObserveStderr != nil)
}

// barrierCreatesPosixGroup mirrors createPosixGroupTermination's selection:
// only the simple barrier and wait-for-posix-group use an owned group.
func barrierCreatesPosixGroup(barrier *TerminationBarrier) bool {
	if barrier == nil {
		return false
	}
	return barrier.WaitForPosixGroup || !barrierIsCustom(barrier)
}

func (p *barrierPromise) wait() bool {
	<-p.done
	return p.result
}

// Event types processed by the loop.
type (
	stdoutChunkEvent struct{ data []byte }
	stderrChunkEvent struct{ data []byte }
	exitEvent        struct {
		observation exitObservation
		waitErr     error
	}
	closeEvent                 struct{}
	timeoutEvent               struct{}
	abortEvent                 struct{}
	initialTerminationEvent    struct{ terminated bool }
	nativeGroupStoppedEvent    struct{ verified bool }
	windowsTrackedSettledEvent struct{ exited bool }
	graceBarrierEvent          struct{}
	graceBarrierResultEvent    struct {
		initial bool
		force   bool
	}
	forceKillEvent       struct{}
	forceCloseEvent      struct{}
	barrierDeadlineEvent struct{}
	spawnEvent           struct{}
	groupTerminatedEvent struct{}
)

func (l *runLoop) emit(event any) {
	select {
	case l.events <- event:
	case <-l.done:
	}
}

func (l *runLoop) start() error {
	launched, err := LaunchWithDefaultProcessLauncher(l.spec, l.capture)
	if err != nil {
		return err
	}
	l.launched = launched
	var child *Child
	if launched != nil && launched.Child != nil {
		child = launched.Child
	} else {
		child, err = SpawnProcess(l.spec)
	}
	if err != nil {
		return err
	}
	l.child = child
	l.cmd = child.getCmd()
	l.stdout = NewOutputSink(maxOutputValue(&l.spec), l.capture)
	l.stderr = NewOutputSink(maxOutputValue(&l.spec), l.capture)

	if launched != nil && launched.OwnedGroup != nil {
		group := launched.OwnedGroup
		l.nativeGroup = ownedGroupTermination{group: group}
		if group.OnTerminated != nil {
			group.OnTerminated(func() {
				l.reporter.Report()
				l.emit(groupTerminatedEvent{})
			})
		}
	} else if barrierCreatesPosixGroup(l.spec.TerminationBarrier) && currentPlatform() != "win32" {
		waitForGroup := l.spec.TerminationBarrier.WaitForPosixGroup
		group := NewPosixGroupTermination(child, func() {
			l.reporter.Report()
			l.emit(groupTerminatedEvent{})
		}, waitForGroup)
		l.nativeGroup = posixGroupTermination{group: group}
	}

	var readers sync.WaitGroup
	if stdoutPipe := child.StdoutPipe(); stdoutPipe != nil {
		readers.Add(1)
		go func() {
			defer readers.Done()
			readStream(stdoutPipe, func(data []byte) { l.emit(stdoutChunkEvent{data: data}) })
		}()
	}
	if stderrPipe := child.StderrPipe(); stderrPipe != nil {
		readers.Add(1)
		go func() {
			defer readers.Done()
			readStream(stderrPipe, func(data []byte) { l.emit(stderrChunkEvent{data: data}) })
		}()
	}

	if stdin := child.StdinPipe(); stdin != nil {
		go func() {
			if len(l.spec.Input) > 0 {
				_, _ = stdin.Write(l.spec.Input)
			}
			_ = stdin.Close()
		}()
	}

	awaitingPid := launched != nil && !hasPid(child)
	l.awaitingPid = awaitingPid
	if awaitingPid {
		child.OnSpawn(func() { l.emit(spawnEvent{}) })
	}

	if l.cmd != nil {
		go func() {
			waitErr := l.cmd.Wait()
			code, signal := exitState(l.cmd.ProcessState, waitErr)
			child.markExit(code, signal)
			l.emit(exitEvent{observation: exitObservation{code: code, signal: signal}, waitErr: waitErr})
			readers.Wait()
			l.emit(closeEvent{})
		}()
	} else {
		child.OnExit(func() {
			code, signal := child.ExitState()
			l.emit(exitEvent{observation: exitObservation{code: code, signal: signal}})
			readers.Wait()
			l.emit(closeEvent{})
		})
	}

	return l.startTimers()
}

func readStream(reader io.Reader, emit func([]byte)) {
	buffer := make([]byte, 32*1024)
	for {
		n, err := reader.Read(buffer)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buffer[:n])
			emit(chunk)
		}
		if err != nil {
			return
		}
	}
}

func hasPid(child *Child) bool {
	_, ok := child.Pid()
	return ok
}

func (l *runLoop) startTimers() error {
	if timeout, ok := timeoutValue(&l.spec); ok {
		l.timeoutTimer = time.AfterFunc(timeout, func() { l.emit(timeoutEvent{}) })
	}
	if l.spec.Context != nil {
		contextDone := l.spec.Context.Done()
		go func() {
			select {
			case <-contextDone:
				l.emit(abortEvent{})
			case <-l.done:
			}
		}()
	}
	return nil
}

func (l *runLoop) run() {
	for {
		select {
		case event := <-l.events:
			l.handle(event)
			if l.settled {
				return
			}
		case <-l.done:
			return
		}
	}
}

func (l *runLoop) handle(event any) {
	switch event := event.(type) {
	case stdoutChunkEvent:
		l.stdout.Write(event.data)
		if l.spec.KillOnOutputLimit && l.stdout.Truncated() {
			l.requestStop()
		}
	case stderrChunkEvent:
		l.stderr.Write(event.data)
		if l.spec.OnStderr != nil {
			l.spec.OnStderr(append([]byte(nil), event.data...))
		}
		if l.spec.TerminationBarrier != nil && l.spec.TerminationBarrier.ObserveStderr != nil {
			l.spec.TerminationBarrier.ObserveStderr(append([]byte(nil), event.data...))
		}
		if l.spec.KillOnOutputLimit && l.stderr.Truncated() {
			l.requestStop()
		}
	case spawnEvent:
		l.awaitingPid = false
		if l.stopDeferred {
			l.clearGraceTimer()
			l.stopDeferred = false
			l.stopAndSettle()
		}
	case timeoutEvent:
		l.timedOut = true
		l.requestStop()
	case abortEvent:
		l.requestStop()
	case groupTerminatedEvent:
		l.reporter.Report()
		if l.barrierStopping {
			l.markBarrierTerminationVerified()
		}
	case initialTerminationEvent:
		if currentPlatform() == "win32" && l.barrierStopping {
			if event.terminated {
				l.markBarrierTerminationVerified()
			} else {
				l.watchTrackedWindowsTreeKill()
			}
		}
	case nativeGroupStoppedEvent:
		l.barrierAttemptComplete = true
		l.barrierTerminationVerified = event.verified
		l.resolveBarrierIfSafe()
	case windowsTrackedSettledEvent:
		if event.exited && l.barrierStopping {
			l.markBarrierTerminationVerified()
		}
	case graceBarrierEvent:
		l.handleGraceForce()
	case graceBarrierResultEvent:
		l.barrierAttemptComplete = true
		l.barrierTerminationVerified = barrierVerification(currentPlatform(), event.initial, event.force)
		l.reporter.ReportIf(l.barrierTerminationVerified)
		if !l.barrierTerminationVerified {
			if currentPlatform() == "win32" {
				l.killRootUnlessTreeKillInFlight()
			} else {
				TerminateChild(l.child, syscall.SIGKILL)
			}
		}
		l.resolveBarrierIfSafe()
	case forceKillEvent:
		TerminateChild(l.child, syscall.SIGKILL)
		l.resolveFromClose(nil, "")
	case forceCloseEvent:
		l.resolveFromClose(nil, "")
	case barrierDeadlineEvent:
		l.settleBarrierOutcome()
	case exitEvent:
		observation := event.observation
		l.deferredExit = &observation
		if l.settled {
			return
		}
		if !l.barrierStopping {
			l.rootExitedBeforeBarrier = true
		}
		if event.waitErr != nil && !isExitError(event.waitErr) {
			if l.barrierStopping {
				l.deferredError = event.waitErr
				l.resolveBarrierIfSafe()
				return
			}
			l.settle(func() { l.err = event.waitErr })
			return
		}
		if l.barrierStopping {
			l.resolveBarrierIfSafe()
		}
	case closeEvent:
		observation := exitObservation{}
		if l.deferredExit != nil {
			observation = *l.deferredExit
		}
		l.deferredClose = &observation
		if l.nativeGroup != nil {
			l.nativeGroup.close()
		} else {
			l.reporter.Report()
		}
		if !l.barrierStopping {
			l.rootExitedBeforeBarrier = true
		}
		if l.barrierStopping {
			l.resolveBarrierIfSafe()
			return
		}
		l.resolveFromClose(observation.code, observation.signal)
	}
}

func isExitError(err error) bool {
	var exitError *exec.ExitError
	return err == nil || errors.As(err, &exitError)
}

func (l *runLoop) settle(act func()) {
	if l.settled {
		return
	}
	l.settled = true
	if l.timeoutTimer != nil {
		l.timeoutTimer.Stop()
	}
	if l.graceTimer != nil {
		l.graceTimer.Stop()
	}
	if l.barrierDeadlineTimer != nil {
		l.barrierDeadlineTimer.Stop()
	}
	close(l.done)
	act()
}

func (l *runLoop) resolveFromClose(code *int, signal string) {
	l.settle(func() {
		l.result = ProcessResult{
			Code:            code,
			Signal:          signal,
			TimedOut:        l.timedOut,
			OutputTruncated: l.stdout.Truncated() || l.stderr.Truncated(),
		}
		if l.spec.CaptureStdoutAsBytes {
			l.result.StdoutBytes = l.stdout.Buffer()
		} else {
			l.result.Stdout = l.stdout.Text()
		}
		if l.spec.CaptureStderrAsBytes {
			l.result.StderrBytes = l.stderr.Buffer()
		} else {
			l.result.Stderr = l.stderr.Text()
		}
	})
}

func (l *runLoop) settleBarrierOutcome() {
	rootExit := l.deferredClose
	if rootExit == nil {
		rootExit = l.deferredExit
	}
	if l.deferredError != nil {
		err := l.deferredError
		l.settle(func() { l.err = err })
		return
	}
	code := (*int)(nil)
	signal := ""
	if rootExit != nil {
		code = rootExit.code
		signal = rootExit.signal
	}
	l.resolveFromClose(code, signal)
}

func (l *runLoop) markBarrierTerminationVerified() {
	l.barrierAttemptComplete = true
	l.barrierTerminationVerified = true
	l.reporter.Report()
	l.resolveBarrierIfSafe()
}

func (l *runLoop) killRootUnlessTreeKillInFlight() {
	if InFlightWindowsTreeKill(l.child) == nil {
		TerminateChild(l.child, syscall.SIGKILL)
	}
}

func (l *runLoop) resolveBarrierIfSafe() {
	rootExit := l.deferredClose
	if rootExit == nil {
		rootExit = l.deferredExit
	}
	if l.barrierTerminationVerified ||
		(l.nativeGroup == nil && l.rootExitedBeforeBarrier && rootExit != nil) {
		l.settleBarrierOutcome()
		return
	}
	if !l.barrierAttemptComplete {
		return
	}
	if l.barrierDeadlineTimer == nil {
		l.barrierDeadlineTimer = time.AfterFunc(
			time.Duration(BarrierUnverifiedExitGraceMs)*time.Millisecond,
			func() { l.emit(barrierDeadlineEvent{}) },
		)
	}
}

func (l *runLoop) signalBarrierTree(signal os.Signal) (bool, error) {
	barrier := l.spec.TerminationBarrier
	if barrier != nil && barrier.Signal != nil {
		return safeBarrierCall(func() (bool, error) { return barrier.Signal(l.child, signal) })
	}
	return safeBarrierCall(func() (bool, error) { return SignalProcessTree(l.child, signal) })
}

func (l *runLoop) forceBarrierTree() (bool, error) {
	barrier := l.spec.TerminationBarrier
	if barrier != nil && barrier.Force != nil {
		return safeBarrierCall(func() (bool, error) { return barrier.Force(l.child) })
	}
	return safeBarrierCall(func() (bool, error) { return ForceTerminateProcessTree(l.child) })
}

func safeBarrierCall(call func() (bool, error)) (verified bool, err error) {
	defer func() {
		if recover() != nil {
			verified = false
			err = nil
		}
	}()
	verified, err = call()
	if err != nil {
		return false, err
	}
	return verified, nil
}

// stopAndSettle starts verified termination and arranges escalation.
func (l *runLoop) stopAndSettle() {
	if l.nativeGroup != nil {
		if l.barrierStopping {
			return
		}
		l.barrierStopping = true
		group := l.nativeGroup
		go func() {
			verified, _ := group.stop()
			l.emit(nativeGroupStoppedEvent{verified: verified})
		}()
		return
	}
	if l.spec.TerminationBarrier != nil {
		l.barrierStopping = true
		l.startInitialBarrier()
		if currentPlatform() == "win32" {
			l.watchTrackedWindowsTreeKill()
		}
	} else {
		TerminateChild(l.child, nil)
	}
	l.ensureGraceTimer()
}

// watchTrackedWindowsTreeKill joins a taskkill that may outlive the caller wait.
func (l *runLoop) watchTrackedWindowsTreeKill() {
	if l.windowsTrackedWatched {
		return
	}
	kill := InFlightWindowsTreeKill(l.child)
	if kill == nil {
		return
	}
	l.windowsTrackedWatched = true
	go func() {
		<-kill.Settled()
		l.emit(windowsTrackedSettledEvent{exited: kill.Verdict() == WindowsTreeKillExited})
	}()
}

func (l *runLoop) startInitialBarrier() *barrierPromise {
	if l.initialBarrier != nil {
		return l.initialBarrier
	}
	promise := &barrierPromise{done: make(chan struct{})}
	l.initialBarrier = promise
	go func() {
		terminated, _ := l.signalBarrierTree(nil)
		promise.result = terminated
		close(promise.done)
		l.emit(initialTerminationEvent{terminated: terminated})
	}()
	return promise
}

func (l *runLoop) ensureGraceTimer() {
	if l.graceTimer != nil {
		return
	}
	l.graceTimer = time.AfterFunc(time.Duration(ProcessExitGraceMs)*time.Millisecond, func() {
		if l.spec.TerminationBarrier != nil {
			l.emit(graceBarrierEvent{})
			return
		}
		l.emit(forceKillEvent{})
	})
}

func (l *runLoop) handleGraceForce() {
	if l.nativeGroup != nil {
		return
	}
	promise := l.startInitialBarrier()
	barrier := l.spec.TerminationBarrier
	custom := barrierIsCustom(barrier)
	win := currentPlatform() == "win32"
	go func() {
		if win && !custom {
			l.emit(graceBarrierResultEvent{initial: promise.wait()})
			return
		}
		forceCh := make(chan bool, 1)
		go func() {
			verified, _ := l.forceBarrierTree()
			forceCh <- verified
		}()
		initial := promise.wait()
		force := <-forceCh
		l.emit(graceBarrierResultEvent{initial: initial, force: force})
	}()
}

func (l *runLoop) requestStop() {
	if !l.awaitingPid {
		l.stopAndSettle()
		return
	}
	if l.stopDeferred {
		return
	}
	l.stopDeferred = true
	if l.launched != nil && l.launched.WithdrawPendingLaunch != nil {
		l.launched.WithdrawPendingLaunch()
	}
	// A stalled launcher must not hold the caller; termination is still reported only by the child.
	if l.graceTimer == nil {
		l.graceTimer = time.AfterFunc(time.Duration(ProcessExitGraceMs)*time.Millisecond, func() {
			l.emit(forceCloseEvent{})
		})
	}
}

func (l *runLoop) clearGraceTimer() {
	if l.graceTimer != nil {
		l.graceTimer.Stop()
		l.graceTimer = nil
	}
}
