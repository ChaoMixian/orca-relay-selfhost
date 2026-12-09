package processhost

import (
	"sync"
	"syscall"
	"time"
)

// ProcessExitGraceMs bounds wait for children that ignore TERM.
const ProcessExitGraceMs = 2_000

// PosixGroupTermination reports verified termination of an owned POSIX group.
type PosixGroupTermination struct {
	child        *Child
	onTerminated func()
	waitForGroup bool

	mu       sync.Mutex
	stopping bool
	reported bool
	started  bool
	done     chan struct{}
	verified bool
	reportCh chan struct{}
}

// NewPosixGroupTermination creates a group termination handle. Use it only for
// children launched in an owned native POSIX group; normal close preserves hook daemons.
func NewPosixGroupTermination(child *Child, onTerminated func(), waitForGroup bool) *PosixGroupTermination {
	return &PosixGroupTermination{
		child:        child,
		onTerminated: onTerminated,
		waitForGroup: waitForGroup,
		done:         make(chan struct{}),
		reportCh:     make(chan struct{}),
	}
}

func (g *PosixGroupTermination) absent() bool {
	pid, ok := g.child.Pid()
	return !ok || pid <= 0 || !processGroupExists(pid)
}

func (g *PosixGroupTermination) report() {
	g.mu.Lock()
	if g.reported {
		g.mu.Unlock()
		return
	}
	g.reported = true
	close(g.reportCh)
	callback := g.onTerminated
	g.mu.Unlock()
	if callback != nil {
		callback()
	}
}

// Stop signals the group and escalates after the grace period. It blocks until
// termination is verified, and repeated calls share the outcome.
func (g *PosixGroupTermination) Stop() bool {
	g.mu.Lock()
	if g.started {
		done := g.done
		g.mu.Unlock()
		<-done
		g.mu.Lock()
		verified := g.verified
		g.mu.Unlock()
		return verified
	}
	g.started = true
	g.stopping = true
	alreadyReported := g.reported
	g.mu.Unlock()

	if alreadyReported || g.absent() {
		g.report()
		g.finish(true)
		return true
	}
	_, _ = SignalProcessTree(g.child, nil)
	if g.absent() {
		g.report()
		g.finish(true)
		return true
	}
	// Close after TERM never cancels force unless the entire group is proven absent.
	grace := time.NewTimer(time.Duration(ProcessExitGraceMs) * time.Millisecond)
	defer grace.Stop()
	select {
	case <-grace.C:
	case <-g.reportCh:
		g.finish(true)
		return true
	}
	verified, _ := ForceTerminateProcessTree(g.child)
	if verified {
		g.report()
	} else {
		_ = g.child.Kill(syscall.SIGKILL)
		if g.waitForGroup {
			pid, ok := g.child.Pid()
			if ok && pid > 0 {
				// SIGKILL may still be pending on a busy host after the supervisor's proof deadline.
				for {
					g.mu.Lock()
					reported := g.reported
					g.mu.Unlock()
					if reported || PosixProcessGroupQuiet(pid) {
						break
					}
					time.Sleep(time.Second)
				}
				g.report()
			}
		}
	}
	g.finish(verified)
	return verified
}

func (g *PosixGroupTermination) finish(verified bool) {
	g.mu.Lock()
	g.verified = verified
	if !g.started {
		g.started = true
		close(g.done)
	}
	alreadyClosed := false
	select {
	case <-g.done:
		alreadyClosed = true
	default:
	}
	if !alreadyClosed {
		close(g.done)
	}
	g.mu.Unlock()
}

// Close reports normal close of the root. With no stop in progress, or with the
// whole group proven absent, this is termination evidence.
func (g *PosixGroupTermination) Close() {
	g.mu.Lock()
	stopping := g.stopping
	g.mu.Unlock()
	if !stopping || g.absent() {
		g.report()
	}
}
