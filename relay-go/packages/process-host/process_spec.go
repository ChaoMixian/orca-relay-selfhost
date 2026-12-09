package processhost

import (
	"context"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"
)

// OutputCapture selects whether the head or the tail of bounded output is retained.
type OutputCapture string

const (
	CaptureHead OutputCapture = "head"
	CaptureTail OutputCapture = "tail"
)

const (
	// DefaultProcessTimeoutMs bounds a run when the spec leaves the timeout unset.
	DefaultProcessTimeoutMs = 30_000
	// DefaultMaxOutputBytes caps captured stdout and stderr independently.
	DefaultMaxOutputBytes = 8 * 1024 * 1024
)

// StdioMode mirrors the subset of Node's stdio selectors this package supports.
type StdioMode string

const (
	StdioPipe    StdioMode = "pipe"
	StdioIgnore  StdioMode = "ignore"
	StdioInherit StdioMode = "inherit"
)

// Stdio describes the three standard streams. A nil Stdio means three pipes.
type Stdio struct {
	Stdin  StdioMode
	Stdout StdioMode
	Stderr StdioMode
}

// PipedStdio reports whether all three streams are pipes.
func (s *Stdio) PipedStdio() bool {
	if s == nil {
		return true
	}
	return s.Stdin == StdioPipe && s.Stdout == StdioPipe && s.Stderr == StdioPipe
}

// TerminationBarrier is present when the caller wants termination evidence before
// a result is settled. The zero value is the equivalent of true. WaitForPosixGroup
// is 'wait-for-posix-group'. Signal and Force are the custom barrier object hooks;
// either may be nil to use the built-in tree termination.
type TerminationBarrier struct {
	WaitForPosixGroup bool
	ObserveStderr     func(chunk []byte)
	Signal            func(child *Child, signal os.Signal) (bool, error)
	Force             func(child *Child) (bool, error)
}

// ProcessSpec describes one child process execution.
type ProcessSpec struct {
	Program string
	Args    []string
	Cwd     string
	Env     map[string]string
	// TimeoutMs uses DefaultProcessTimeoutMs when nil. A negative value disables the timeout.
	TimeoutMs *int
	// Input is written to stdin and then stdin is closed. Omit to close stdin immediately.
	Input []byte
	// MaxOutputBytes uses DefaultMaxOutputBytes when nil.
	MaxOutputBytes       *int
	CaptureStdoutAsBytes bool
	CaptureStderrAsBytes bool
	KillOnOutputLimit    bool
	// Context aborts the run; an aborted context still resolves with the process result.
	Context context.Context
	// Detached keeps the child in its own POSIX process group for tree termination.
	Detached bool
	// WindowsVerbatimArguments preserves a caller-owned Windows command line.
	WindowsVerbatimArguments bool
	Stdio                    *Stdio
	// Serialization is retained for API parity. Go stdlib has no IPC serialization
	// channel, so the field is ignored.
	Serialization string
	// TerminationBarrier enables verified tree termination. See TerminationBarrier.
	TerminationBarrier *TerminationBarrier
	// OnChildTerminated runs once when the child is reported terminated.
	OnChildTerminated func()
	// OnStderr receives every raw stderr chunk, including bytes past the capture cap.
	OnStderr func(chunk []byte)
	// Launch starts the child elsewhere. A nil Launch uses the default launcher.
	Launch LaunchFunc
}

// PipedProcessSpec is a ProcessSpec whose stdio is pipes.
type PipedProcessSpec = ProcessSpec

// ProcessResult is the settled outcome of a run. Code is nil when the process
// was killed by a signal (or never started).
type ProcessResult struct {
	Code            *int
	Signal          string
	Stdout          string
	StdoutBytes     []byte
	Stderr          string
	StderrBytes     []byte
	TimedOut        bool
	OutputTruncated bool
}

// ProcessTerminationBarrier is the custom barrier hook shape.
type ProcessTerminationBarrier = TerminationBarrier

// LaunchedProcess is a child started elsewhere. Its pid may arrive with a spawn
// event, and a launch not yet started can be withdrawn.
type LaunchedProcess struct {
	Child                 *Child
	WithdrawPendingLaunch func()
	// OwnedGroup delegates stop/close when the launcher owns a POSIX group elsewhere.
	OwnedGroup *OwnedGroup
}

// OwnedGroup is a foreign-owned POSIX process group.
type OwnedGroup struct {
	Stop         func() (bool, error)
	Close        func()
	OnTerminated func(listener func())
}

// LaunchFunc starts a process off the current goroutine; nil means start here.
type LaunchFunc func(spec ProcessSpec, capture OutputCapture) (*LaunchedProcess, error)

// Child is a started process handle. It is safe for concurrent use.
type Child struct {
	cmd    *exec.Cmd
	mu     sync.Mutex
	pid    int
	hasPid bool

	exitCode   *int
	signalCode string
	exited     bool

	spawnListeners []func()
	exitListeners  []func()

	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr io.ReadCloser

	windowsTreeKill *WindowsTreeKill

	killFn func(signal os.Signal) error
}

// NewChild wraps a pid and kill function. It is primarily for launchers and tests.
func NewChild(pid int, kill func(signal os.Signal) error) *Child {
	c := &Child{pid: pid, hasPid: pid > 0, killFn: kill}
	return c
}

// Pid reports the child pid and whether it is known.
func (c *Child) Pid() (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pid, c.hasPid
}

// Exited reports whether an exit code or signal has been observed.
func (c *Child) Exited() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.exited
}

// ExitState returns the observed exit code and signal name.
func (c *Child) ExitState() (*int, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.exitCode, c.signalCode
}

// StdinPipe returns the writable stdin pipe, if stdio requested one.
func (c *Child) StdinPipe() io.WriteCloser { return c.stdin }

// StdoutPipe returns the readable stdout pipe, if stdio requested one.
func (c *Child) StdoutPipe() io.ReadCloser { return c.stdout }

// StderrPipe returns the readable stderr pipe, if stdio requested one.
func (c *Child) StderrPipe() io.ReadCloser { return c.stderr }

// Kill sends signal, or the platform default when signal is nil.
func (c *Child) Kill(signal os.Signal) error {
	c.mu.Lock()
	kill := c.killFn
	c.mu.Unlock()
	if kill == nil {
		return nil
	}
	return kill(signal)
}

// OnExit registers a listener run once when exit is observed.
func (c *Child) OnExit(listener func()) {
	c.mu.Lock()
	if c.exited {
		c.mu.Unlock()
		listener()
		return
	}
	c.exitListeners = append(c.exitListeners, listener)
	c.mu.Unlock()
}

// OnSpawn registers a listener run once when the pid becomes known.
func (c *Child) OnSpawn(listener func()) {
	c.mu.Lock()
	if c.hasPid {
		c.mu.Unlock()
		listener()
		return
	}
	c.spawnListeners = append(c.spawnListeners, listener)
	c.mu.Unlock()
}

func (c *Child) markSpawn(pid int) {
	c.mu.Lock()
	if !c.hasPid && pid > 0 {
		c.pid = pid
		c.hasPid = true
	}
	listeners := c.spawnListeners
	c.spawnListeners = nil
	c.mu.Unlock()
	for _, listener := range listeners {
		listener()
	}
}

func (c *Child) markExit(code *int, signal string) {
	c.mu.Lock()
	if c.exited {
		c.mu.Unlock()
		return
	}
	c.exited = true
	c.exitCode = code
	c.signalCode = signal
	listeners := c.exitListeners
	c.exitListeners = nil
	c.mu.Unlock()
	for _, listener := range listeners {
		listener()
	}
}

func (c *Child) setPid(pid int) {
	c.mu.Lock()
	c.pid = pid
	c.hasPid = pid > 0
	c.mu.Unlock()
}

// SetPid records a pid that arrives after launch.
func (c *Child) SetPid(pid int) { c.markSpawn(pid) }

// MarkExited records an exit observation. Launchers and tests use it.
func (c *Child) MarkExited(code *int, signal string) { c.markExit(code, signal) }

func (c *Child) setCmd(cmd *exec.Cmd) {
	c.mu.Lock()
	c.cmd = cmd
	c.mu.Unlock()
}

func (c *Child) getCmd() *exec.Cmd {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cmd
}

// defaultCapture normalizes the optional capture argument.
func defaultCapture(capture []OutputCapture) OutputCapture {
	if len(capture) > 0 && capture[0] == CaptureTail {
		return CaptureTail
	}
	return CaptureHead
}

// timeoutValue resolves the optional TimeoutMs field.
func timeoutValue(spec *ProcessSpec) (time.Duration, bool) {
	ms := DefaultProcessTimeoutMs
	if spec.TimeoutMs != nil {
		ms = *spec.TimeoutMs
	}
	if ms < 0 {
		return 0, false
	}
	return time.Duration(ms) * time.Millisecond, true
}

func maxOutputValue(spec *ProcessSpec) int {
	if spec.MaxOutputBytes != nil {
		return *spec.MaxOutputBytes
	}
	return DefaultMaxOutputBytes
}
