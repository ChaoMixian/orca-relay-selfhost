package processhost

import "os"

// ForkSpec preserves Node fork semantics for the subset Go can express.
// Node's IPC channel and serialization have no Go stdlib equivalent; the
// Serialization field is accepted but no channel is created.
type ForkSpec struct {
	ModulePath    string
	Args          []string
	Cwd           string
	Env           map[string]string
	Detached      bool
	Stdio         *Stdio
	ExecPath      string
	ExecArgv      []string
	Serialization string
}

// ForkProcess launches modulePath with execArgv before it, like Node's fork.
// Go has no built-in IPC channel; callers needing one must provide their own.
func ForkProcess(spec ForkSpec) (*Child, error) {
	executable := spec.ExecPath
	if executable == "" {
		resolved, err := os.Executable()
		if err != nil {
			return nil, err
		}
		executable = resolved
	}
	args := make([]string, 0, len(spec.ExecArgv)+len(spec.Args)+1)
	args = append(args, spec.ExecArgv...)
	args = append(args, spec.ModulePath)
	args = append(args, spec.Args...)
	stdio := spec.Stdio
	if stdio == nil {
		stdio = &Stdio{Stdin: StdioPipe, Stdout: StdioPipe, Stderr: StdioPipe}
	}
	options := SpawnOptions{
		Cwd:         spec.Cwd,
		Env:         spec.Env,
		Stdio:       stdio,
		Detached:    spec.Detached,
		WindowsHide: true,
	}
	return spawnNativeProcess(executable, args, options, nil, nil)
}

// ForkArgs returns the argv Node's fork would place after the executable.
func ForkArgs(spec ForkSpec) []string {
	args := make([]string, 0, len(spec.ExecArgv)+len(spec.Args)+1)
	args = append(args, spec.ExecArgv...)
	args = append(args, spec.ModulePath)
	args = append(args, spec.Args...)
	return args
}
