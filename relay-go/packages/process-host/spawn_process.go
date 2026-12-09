package processhost

import (
	"os"
	"sync"
)

// ProcessLauncher starts a process, optionally off the caller's goroutine.
type ProcessLauncher = LaunchFunc

var (
	launcherMu      sync.Mutex
	defaultLauncher LaunchFunc
)

// SetDefaultProcessLauncher installs the launcher RunProcess uses for specs
// without their own Launch. A nil launcher spawns on the calling goroutine.
func SetDefaultProcessLauncher(next LaunchFunc) {
	launcherMu.Lock()
	defaultLauncher = next
	launcherMu.Unlock()
}

// LaunchWithDefaultProcessLauncher uses spec.Launch, then the default launcher,
// then returns nil to spawn locally.
func LaunchWithDefaultProcessLauncher(spec ProcessSpec, capture OutputCapture) (*LaunchedProcess, error) {
	if spec.Launch != nil {
		return spec.Launch(spec, capture)
	}
	launcherMu.Lock()
	launcher := defaultLauncher
	launcherMu.Unlock()
	if launcher == nil {
		return nil, nil
	}
	return launcher(spec, capture)
}

// SpawnProcess starts a child. Callers own stream error handling.
func SpawnProcess(spec ProcessSpec, selection ...*NativeExecutableSelection) (*Child, error) {
	resolved, err := ResolveSpawn(spec, currentPlatform())
	if err != nil {
		return nil, err
	}
	var selected *NativeExecutableSelection
	if len(selection) > 0 {
		if selection[0] != nil && selection[0].Program == resolved.File {
			selected = selection[0]
		}
	}
	var observer func(string, []string, int64)
	if HasSpawnObserver() {
		observer = NotifySpawnObserver
	}
	return spawnNativeProcess(resolved.File, resolved.Args, resolved.Options, selected, observer)
}

// TerminateChild is a best-effort root termination; tree termination is separate.
func TerminateChild(child *Child, signal os.Signal) {
	if child == nil {
		return
	}
	_ = child.Kill(signal)
}
