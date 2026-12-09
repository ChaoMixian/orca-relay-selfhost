package processhost

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// IsolatedSpawner starts a detached Windows process in a new job so it inherits
// none of Orca's handles. It returns the pid and exit-watch diagnostics.
type IsolatedSpawner func(file, commandLine, cwd, environmentBlock string, onExit func(code int)) (IsolatedSpawnResult, error)

// IsolatedSpawnResult is the native spawner's result.
type IsolatedSpawnResult struct {
	Pid             int
	ExitWatchError  *int
	BreakawayDenied bool
}

// DetachedSpec describes a detached, stdio-ignoring spawn.
type DetachedSpec = ProcessSpec

var (
	isolatedMu       sync.Mutex
	isolatedSpawner  IsolatedSpawner
	isolatedPlatform = currentPlatform()
)

// SetIsolatedSpawner installs the native spawner; nil falls back to libuv-style spawn.
func SetIsolatedSpawner(next IsolatedSpawner) {
	isolatedMu.Lock()
	isolatedSpawner = next
	isolatedMu.Unlock()
}

// SetIsolatedSpawnPlatformForTests lets POSIX hosts exercise the Windows branch.
func SetIsolatedSpawnPlatformForTests(platform string) {
	isolatedMu.Lock()
	if platform == "" {
		isolatedPlatform = currentPlatform()
	} else {
		isolatedPlatform = platform
	}
	isolatedMu.Unlock()
}

func isolatedSpawnerSnapshot() (IsolatedSpawner, string) {
	isolatedMu.Lock()
	defer isolatedMu.Unlock()
	return isolatedSpawner, isolatedPlatform
}

var detachedSignalProcess = func(pid int, signal os.Signal) error {
	process, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return signalProcessForDetached(process, signal)
}

// SetDetachedSignalProcessForTests replaces the detached kill primitive.
func SetDetachedSignalProcessForTests(fn func(pid int, signal os.Signal) error) {
	if fn == nil {
		detachedSignalProcess = func(pid int, signal os.Signal) error {
			process, err := os.FindProcess(pid)
			if err != nil {
				return err
			}
			return signalProcessForDetached(process, signal)
		}
		return
	}
	detachedSignalProcess = fn
}

var requiredWindowsEnv = []string{
	"HOMEDRIVE", "HOMEPATH", "LOGONSERVER", "PATH", "SYSTEMDRIVE", "SYSTEMROOT",
	"TEMP", "USERDOMAIN", "USERNAME", "USERPROFILE", "WINDIR",
}

// BuildWindowsEnvironmentBlock mirrors libuv's make_program_env: required
// variables filled in, sorted case-insensitively, and double-NUL ended.
func BuildWindowsEnvironmentBlock(env map[string]string, parentEnv map[string]string) string {
	if parentEnv == nil {
		parentEnv = processEnvMap()
	}
	entries := make(map[string]string)
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		upper := strings.ToUpper(key)
		if _, exists := entries[upper]; exists {
			continue
		}
		entries[upper] = key + "=" + env[key]
	}
	for _, required := range requiredWindowsEnv {
		if _, exists := entries[required]; exists {
			continue
		}
		if key, ok := firstEnvKey(parentEnv, required); ok {
			entries[required] = key + "=" + parentEnv[key]
		}
	}
	uppers := make([]string, 0, len(entries))
	for upper := range entries {
		uppers = append(uppers, upper)
	}
	sort.Strings(uppers)
	var block strings.Builder
	for _, upper := range uppers {
		block.WriteString(entries[upper])
		block.WriteByte(0)
	}
	block.WriteByte(0)
	return block.String()
}

// DetachedEvent is one EventEmitter-compatible detached child event.
type DetachedEvent struct {
	Type   string
	Code   *int
	Signal string
	Err    error
}

// DetachedChild is a detached child handle with spawn/exit/close/error events.
type DetachedChild struct {
	events chan DetachedEvent

	mu         sync.Mutex
	pid        int
	hasPid     bool
	exited     bool
	untracked  bool
	killedWith string
	real       *Child
}

func newDetachedChild() *DetachedChild {
	return &DetachedChild{events: make(chan DetachedEvent, 8)}
}

// Events returns the event stream.
func (c *DetachedChild) Events() <-chan DetachedEvent { return c.events }

// Pid returns the known pid.
func (c *DetachedChild) Pid() (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pid, c.hasPid
}

// Unref is a no-op: the native exit watch never holds the event loop.
func (c *DetachedChild) Unref() {}

// Kill sends signal (SIGTERM by default) and reports whether it was delivered.
func (c *DetachedChild) Kill(signal os.Signal) bool {
	c.mu.Lock()
	if c.real != nil {
		real := c.real
		c.mu.Unlock()
		err := real.Kill(signal)
		return err == nil
	}
	if !c.hasPid || c.exited || c.untracked {
		c.mu.Unlock()
		return false
	}
	pid := c.pid
	if signal == nil {
		signal = terminateSignal()
	}
	name := osSignalName(signal)
	c.mu.Unlock()
	if err := detachedSignalProcess(pid, signal); err != nil {
		return false
	}
	c.mu.Lock()
	c.killedWith = name
	c.mu.Unlock()
	return true
}

// SpawnDetachedWithoutInheritance starts a detached, stdio-ignoring child.
func SpawnDetachedWithoutInheritance(spec DetachedSpec) (*DetachedChild, error) {
	spawner, platform := isolatedSpawnerSnapshot()
	fallback := func() (*DetachedChild, error) {
		fallbackSpec := spec
		fallbackSpec.Detached = true
		fallbackSpec.Stdio = &Stdio{Stdin: StdioIgnore, Stdout: StdioIgnore, Stderr: StdioIgnore}
		child, err := SpawnProcess(fallbackSpec)
		wrapped := newDetachedChild()
		if err != nil {
			return nil, err
		}
		pid, _ := child.Pid()
		wrapped.mu.Lock()
		wrapped.real = child
		wrapped.pid = pid
		wrapped.hasPid = pid > 0
		wrapped.mu.Unlock()
		child.OnExit(func() {
			code, signal := child.ExitState()
			wrapped.mu.Lock()
			wrapped.exited = true
			wrapped.mu.Unlock()
			event := DetachedEvent{Type: "exit", Code: code, Signal: signal}
			wrapped.events <- event
			wrapped.events <- DetachedEvent{Type: "close", Code: code, Signal: signal}
		})
		go func() { wrapped.events <- DetachedEvent{Type: "spawn"} }()
		return wrapped, nil
	}
	if platform != "win32" || spawner == nil {
		return fallback()
	}
	resolved, err := ResolveSpawn(detachedSpecWithStdio(spec), "win32")
	if err != nil {
		return nil, err
	}
	if resolved.Options.WindowsVerbatimArguments || !Win32IsAbsolute(resolved.File) {
		return fallback()
	}
	child := newDetachedChild()
	all := make([]string, 0, len(resolved.Args)+1)
	all = append(all, resolved.File)
	all = append(all, resolved.Args...)
	quoted := make([]string, len(all))
	for index, value := range all {
		quoted[index] = QuoteWindowsArgumentLikeLibuv(value)
	}
	commandLine := strings.Join(quoted, " ")
	startedAt := time.Now()
	var started bool
	if HasSpawnObserver() {
		started = true
	}
	env := resolved.Options.Env
	if env == nil {
		env = processEnvMap()
	}
	onExit := func(code int) {
		child.mu.Lock()
		child.exited = true
		killedWith := child.killedWith
		child.mu.Unlock()
		if killedWith != "" {
			child.events <- DetachedEvent{Type: "exit", Signal: killedWith}
			child.events <- DetachedEvent{Type: "close", Signal: killedWith}
			return
		}
		child.events <- DetachedEvent{Type: "exit", Code: new(code)}
		child.events <- DetachedEvent{Type: "close", Code: new(code)}
	}
	var spawned IsolatedSpawnResult
	var spawnErr error
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				spawnErr = fmt.Errorf("isolated spawner panic: %v", recovered)
			}
		}()
		spawned, spawnErr = spawner(resolved.File, commandLine, spec.Cwd, BuildWindowsEnvironmentBlock(env, processEnvMap()), onExit)
	}()
	if spawnErr != nil {
		go func() { child.events <- DetachedEvent{Type: "error", Err: spawnErr} }()
		return child, nil
	}
	child.mu.Lock()
	child.pid = spawned.Pid
	child.hasPid = spawned.Pid > 0
	child.mu.Unlock()
	if started {
		NotifySpawnObserver(resolved.File, resolved.Args, time.Since(startedAt).Milliseconds())
	}
	if spawned.BreakawayDenied {
		fmt.Fprintf(os.Stderr, "[process-host] pid %d could not break away from this process's job\n", spawned.Pid)
	}
	if spawned.ExitWatchError != nil {
		child.mu.Lock()
		child.untracked = true
		child.mu.Unlock()
		fmt.Fprintf(os.Stderr, "[process-host] pid %d is untracked: its exit is unobservable (Win32 error %d), so kill() will refuse it\n", spawned.Pid, *spawned.ExitWatchError)
	}
	go func() { child.events <- DetachedEvent{Type: "spawn"} }()
	return child, nil
}

// DetachedSpecWithStdio normalizes the detached stdio before resolution.
func detachedSpecWithStdio(spec DetachedSpec) DetachedSpec {
	spec.Detached = true
	spec.Stdio = &Stdio{Stdin: StdioIgnore, Stdout: StdioIgnore, Stderr: StdioIgnore}
	return spec
}
