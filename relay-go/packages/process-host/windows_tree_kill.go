package processhost

import (
	"os/exec"
	"strconv"
	"sync"
	"time"
)

// WindowsTreeKillVerdict is the evidence level for a Windows tree kill.
type WindowsTreeKillVerdict string

const (
	WindowsTreeKillLive         WindowsTreeKillVerdict = "live"
	WindowsTreeKillUnverifiable WindowsTreeKillVerdict = "unverifiable"
	WindowsTreeKillExited       WindowsTreeKillVerdict = "exited"
)

// SettledWindowsTreeKillVerdict is a verdict that is no longer live.
type SettledWindowsTreeKillVerdict string

const (
	WindowsTreeKillSettledExited       SettledWindowsTreeKillVerdict = SettledWindowsTreeKillVerdict(WindowsTreeKillExited)
	WindowsTreeKillSettledUnverifiable SettledWindowsTreeKillVerdict = SettledWindowsTreeKillVerdict(WindowsTreeKillUnverifiable)
)

const (
	// WindowsTaskkillWaitMs bounds one caller's wait, not the tracked kill.
	WindowsTaskkillWaitMs = 5_000
	// WindowsTaskkillDeadlineMs bounds the whole tracked kill.
	WindowsTaskkillDeadlineMs = 30_000
	// WindowsTaskkillAfterRootExitMs bounds taskkill after the root exits.
	WindowsTaskkillAfterRootExitMs = 2_000
)

// TaskkillProcess is a started taskkill, or a test fake.
type TaskkillProcess interface {
	Pid() int
	Kill() error
	OnClose(listener func(code int))
	OnError(listener func(error))
}

// WindowsTreeKill tracks one taskkill invocation.
type WindowsTreeKill struct {
	mu      sync.Mutex
	verdict WindowsTreeKillVerdict
	settled chan SettledWindowsTreeKillVerdict
}

// Verdict returns the current verdict.
func (k *WindowsTreeKill) Verdict() WindowsTreeKillVerdict {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.verdict
}

// Settled returns a channel closed after the verdict is recorded.
func (k *WindowsTreeKill) Settled() <-chan SettledWindowsTreeKillVerdict { return k.settled }

// TaskkillLauncher starts taskkill for a root pid.
type TaskkillLauncher func(rootPid int) (TaskkillProcess, error)

var (
	taskkillMu              sync.Mutex
	launchTaskkill          TaskkillLauncher = launchSystemTaskkill
	treeKills                                = make(map[*Child]*WindowsTreeKill)
	taskkillDeadlineMs                       = WindowsTaskkillDeadlineMs
	taskkillAfterRootExitMs                  = WindowsTaskkillAfterRootExitMs
)

// SetWindowsTaskkillTimingForTests shortens deadline timers; zero values restore defaults.
func SetWindowsTaskkillTimingForTests(deadlineMs, afterRootExitMs int) {
	taskkillMu.Lock()
	if deadlineMs > 0 {
		taskkillDeadlineMs = deadlineMs
	} else {
		taskkillDeadlineMs = WindowsTaskkillDeadlineMs
	}
	if afterRootExitMs > 0 {
		taskkillAfterRootExitMs = afterRootExitMs
	} else {
		taskkillAfterRootExitMs = WindowsTaskkillAfterRootExitMs
	}
	taskkillMu.Unlock()
}

// SetWindowsTaskkillLauncherForTests replaces the launcher; nil restores it.
func SetWindowsTaskkillLauncherForTests(launcher TaskkillLauncher) {
	taskkillMu.Lock()
	if launcher == nil {
		launchTaskkill = launchSystemTaskkill
	} else {
		launchTaskkill = launcher
	}
	taskkillMu.Unlock()
}

// TrackedWindowsTreeKill returns a tree kill still usable for this child handle.
func TrackedWindowsTreeKill(child *Child) *WindowsTreeKill {
	taskkillMu.Lock()
	kill := treeKills[child]
	taskkillMu.Unlock()
	if kill != nil && kill.Verdict() != WindowsTreeKillUnverifiable {
		return kill
	}
	return nil
}

// WindowsTreeKillFor returns any tree kill started for this handle.
func WindowsTreeKillFor(child *Child) *WindowsTreeKill {
	taskkillMu.Lock()
	defer taskkillMu.Unlock()
	return treeKills[child]
}

// InFlightWindowsTreeKill returns the tracked kill only while it is live.
func InFlightWindowsTreeKill(child *Child) *WindowsTreeKill {
	kill := WindowsTreeKillFor(child)
	if kill == nil || kill.Verdict() != WindowsTreeKillLive {
		return nil
	}
	return kill
}

// StartWindowsTreeKill delays the root fallback until taskkill fails or its
// deadline expires. Existing live/settled kills for the handle are reused.
func StartWindowsTreeKill(child *Child, rootPid int, killRoot func()) *WindowsTreeKill {
	taskkillMu.Lock()
	if existing := treeKills[child]; existing != nil && existing.Verdict() != WindowsTreeKillUnverifiable {
		taskkillMu.Unlock()
		return existing
	}
	kill := &WindowsTreeKill{verdict: WindowsTreeKillLive, settled: make(chan SettledWindowsTreeKillVerdict)}
	treeKills[child] = kill
	taskkillMu.Unlock()

	taskkillMu.Lock()
	launcher := launchTaskkill
	deadlineMs := taskkillDeadlineMs
	afterExitMs := taskkillAfterRootExitMs
	taskkillMu.Unlock()

	var deadline *time.Timer
	var afterRootExit *time.Timer
	var once sync.Once
	var killer TaskkillProcess

	finish := func(next SettledWindowsTreeKillVerdict) {
		once.Do(func() {
			kill.mu.Lock()
			if kill.verdict != WindowsTreeKillLive {
				kill.mu.Unlock()
				return
			}
			kill.verdict = WindowsTreeKillVerdict(next)
			deadlineTimer := deadline
			afterExitTimer := afterRootExit
			kill.mu.Unlock()
			if deadlineTimer != nil {
				deadlineTimer.Stop()
			}
			if afterExitTimer != nil {
				afterExitTimer.Stop()
			}
			if next == WindowsTreeKillSettledUnverifiable && killRoot != nil {
				killRoot()
			}
			close(kill.settled)
		})
	}

	abandon := func() {
		if killer != nil {
			_ = killer.Kill()
		}
		finish(WindowsTreeKillSettledUnverifiable)
	}

	onRootExit := func() {
		kill.mu.Lock()
		live := kill.verdict == WindowsTreeKillLive
		existing := afterRootExit
		kill.mu.Unlock()
		if !live || existing != nil {
			return
		}
		timer := time.AfterFunc(time.Duration(afterExitMs)*time.Millisecond, func() {
			abandon()
		})
		kill.mu.Lock()
		afterRootExit = timer
		kill.mu.Unlock()
	}

	var launchErr error
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				launchErr = errTaskkillLaunch
			}
		}()
		killer, launchErr = launcher(rootPid)
	}()
	if launchErr != nil || killer == nil {
		finish(WindowsTreeKillSettledUnverifiable)
		return kill
	}
	adjustTaskkillPriority(killer.Pid())
	killer.OnClose(func(code int) {
		if code == 0 {
			finish(WindowsTreeKillSettledExited)
		} else {
			finish(WindowsTreeKillSettledUnverifiable)
		}
	})
	killer.OnError(func(error) { finish(WindowsTreeKillSettledUnverifiable) })
	timer := time.AfterFunc(time.Duration(deadlineMs)*time.Millisecond, func() {
		abandon()
	})
	kill.mu.Lock()
	if kill.verdict == WindowsTreeKillLive {
		deadline = timer
	} else {
		timer.Stop()
	}
	kill.mu.Unlock()
	child.OnExit(onRootExit)
	if child.Exited() {
		onRootExit()
	}
	return kill
}

// WaitForWindowsTreeKill waits up to waitMs for the tracked kill to settle.
func WaitForWindowsTreeKill(kill *WindowsTreeKill, waitMs int) bool {
	if kill == nil {
		return false
	}
	if kill.Verdict() != WindowsTreeKillLive {
		return kill.Verdict() == WindowsTreeKillExited
	}
	timer := time.NewTimer(time.Duration(waitMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-kill.settled:
		return kill.Verdict() == WindowsTreeKillExited
	case <-timer.C:
		return false
	}
}

// waitForWindowsTreeKillDefault mirrors the TypeScript default wait.
func waitForWindowsTreeKillDefault(kill *WindowsTreeKill) bool {
	return WaitForWindowsTreeKill(kill, WindowsTaskkillWaitMs)
}

type taskkillLaunchError struct{}

func (taskkillLaunchError) Error() string { return "taskkill launch failed" }

var errTaskkillLaunch = taskkillLaunchError{}

// execTaskkill is a real taskkill process.
type execTaskkill struct {
	cmd        *exec.Cmd
	pid        int
	mu         sync.Mutex
	closeFuncs []func(int)
	errFuncs   []func(error)
	done       chan struct{}
	completed  bool
	exitCode   int
	waitErr    error
}

func launchSystemTaskkill(rootPid int) (TaskkillProcess, error) {
	cmd := exec.Command(WindowsSystem32Binary("taskkill.exe", nil),
		"/pid", strconv.Itoa(rootPid), "/t", "/f")
	cmd.Stdout = nil
	cmd.Stderr = nil
	configureHideWindow(cmd)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	process := &execTaskkill{cmd: cmd, pid: cmd.Process.Pid, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		process.mu.Lock()
		process.completed = true
		process.waitErr = err
		if err == nil {
			process.exitCode = cmd.ProcessState.ExitCode()
		}
		closeFuncs := process.closeFuncs
		errFuncs := process.errFuncs
		process.closeFuncs = nil
		process.errFuncs = nil
		process.mu.Unlock()
		if err != nil {
			for _, listener := range errFuncs {
				listener(err)
			}
			for _, listener := range closeFuncs {
				listener(-1)
			}
			return
		}
		for _, listener := range closeFuncs {
			listener(process.exitCode)
		}
	}()
	return process, nil
}

func (p *execTaskkill) Pid() int { return p.pid }

func (p *execTaskkill) Kill() error {
	if p.cmd.Process == nil {
		return nil
	}
	return p.cmd.Process.Kill()
}

func (p *execTaskkill) OnClose(listener func(code int)) {
	p.mu.Lock()
	if p.completed {
		completed := true
		code := p.exitCode
		err := p.waitErr
		p.mu.Unlock()
		if completed && err == nil {
			listener(code)
		}
		return
	}
	p.closeFuncs = append(p.closeFuncs, listener)
	p.mu.Unlock()
}

func (p *execTaskkill) OnError(listener func(error)) {
	p.mu.Lock()
	if p.completed {
		err := p.waitErr
		p.mu.Unlock()
		if err != nil {
			listener(err)
		}
		return
	}
	p.errFuncs = append(p.errFuncs, listener)
	p.mu.Unlock()
}
