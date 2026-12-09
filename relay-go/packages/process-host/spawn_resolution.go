package processhost

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

// SpawnOptions is the platform-independent part of a resolved spawn.
type SpawnOptions struct {
	Cwd                      string
	Env                      map[string]string
	Stdio                    *Stdio
	Detached                 bool
	WindowsHide              bool
	WindowsVerbatimArguments bool
	Argv0                    string
}

// ResolvedSpawn is a spawn plan after WSL guards and Windows shim resolution.
type ResolvedSpawn struct {
	File    string
	Args    []string
	Options SpawnOptions
}

// ResolveSpawn plans a spawn for platform. It is host-independent for Windows tests.
func ResolveSpawn(spec ProcessSpec, platform string) (ResolvedSpawn, error) {
	args := append([]string(nil), spec.Args...)
	if err := AssertWSLNotLatchedAbsent(spec.Program); err != nil {
		return ResolvedSpawn{}, err
	}
	if err := AssertWSLDistroAllowed(spec.Program, args); err != nil {
		return ResolvedSpawn{}, err
	}
	stdio := spec.Stdio
	if stdio == nil {
		stdio = &Stdio{Stdin: StdioPipe, Stdout: StdioPipe, Stderr: StdioPipe}
	}
	detached := spec.Detached
	if spec.TerminationBarrier != nil && platform != "win32" {
		detached = true
	}
	base := SpawnOptions{
		Cwd:                      spec.Cwd,
		Env:                      spec.Env,
		Stdio:                    stdio,
		Detached:                 detached,
		WindowsHide:              true,
		WindowsVerbatimArguments: spec.WindowsVerbatimArguments,
	}

	if platform != "win32" || !IsCmdInterpretedProgram(spec.Program) {
		return ResolvedSpawn{File: spec.Program, Args: args, Options: base}, nil
	}

	env := spec.Env
	if env == nil {
		env = processEnvMap()
	}
	// Direct shim resolution avoids cmd escaping, EDR obfuscation flags, and multiline-argument limits.
	if shim := ResolveWindowsCmdShim(spec.Program, env); shim != nil {
		nextArgs := append([]string(nil), shim.PrefixArgs...)
		nextArgs = append(nextArgs, args...)
		options := base
		if shim.Env != nil {
			options.Env = shim.Env
		}
		// Node must quote argv normally after replacing the caller-owned cmd line.
		options.WindowsVerbatimArguments = false
		return ResolvedSpawn{File: shim.Program, Args: nextArgs, Options: options}, nil
	}

	// Node rejects direct .cmd/.bat spawns; build the cmd line ourselves to preserve quoting and hiding.
	comSpec := "cmd.exe"
	if value, ok := envLookup(spec.Env, "ComSpec"); ok {
		comSpec = value
	} else if value, ok := envLookup(processEnvMap(), "ComSpec"); ok {
		comSpec = value
	}
	commandLine, err := BuildWindowsCmdShimCommandLine(spec.Program, args)
	if err != nil {
		return ResolvedSpawn{}, err
	}
	options := base
	options.WindowsVerbatimArguments = true
	return ResolvedSpawn{File: comSpec, Args: []string{commandLine}, Options: options}, nil
}

// spawnAttempt is one native executable attempt.
type spawnAttemptFunc func(file string, args []string, options SpawnOptions) (*exec.Cmd, error)

// spawnNativeProcess starts file with Go's native process API, retrying with the
// original program when a native PATH candidate cannot start.
func spawnNativeProcess(program string, args []string, options SpawnOptions, selection *NativeExecutableSelection, observe func(file string, args []string, blockMs int64)) (*Child, error) {
	startedAt := time.Now()
	selected := NativeExecutableSelection{Program: program, File: program}
	resolveEnv := options.Env
	if resolveEnv == nil {
		resolveEnv = processEnvMap()
	}
	if nativeEligible(options) {
		if selection != nil {
			selected = *selection
		} else {
			selected = ResolveNativeExecutable(program, resolveEnv)
		}
	}
	file := NativeExecutableResolverDefault.File(selected, resolveEnv)

	launch := func(binary string) (*Child, error) {
		defer func() {
			if observe != nil {
				observe(binary, args, time.Since(startedAt).Milliseconds())
			}
			startedAt = time.Now()
		}()
		cmdOptions := options
		if binary != program {
			cmdOptions.Argv0 = options.Argv0
			if cmdOptions.Argv0 == "" {
				cmdOptions.Argv0 = program
			}
		}
		child, cmd, err := startNativeCommand(binary, args, cmdOptions)
		if err == nil && child.pidPositive() && cmd.Process != nil {
			dropInheritedNiceBoost(cmd.Process.Pid)
		}
		return child, err
	}

	child, err := launch(file)
	if err == nil {
		return child, nil
	}
	if file == program || !spawnFailure(err) {
		return nil, err
	}
	fallback, fallbackErr := launch(program)
	if fallbackErr != nil {
		return nil, fallbackErr
	}
	if pid, ok := fallback.Pid(); ok && pid > 0 {
		NativeExecutableResolverDefault.NativeFallbackStarted(selected)
	}
	return fallback, nil
}

func (c *Child) pidPositive() bool {
	pid, ok := c.Pid()
	return ok && pid > 0
}

func nativeEligible(options SpawnOptions) bool {
	stdio := options.Stdio
	if stdio == nil {
		return true
	}
	for _, mode := range []StdioMode{stdio.Stdin, stdio.Stdout, stdio.Stderr} {
		if mode != "" && mode != StdioPipe && mode != StdioIgnore && mode != StdioInherit {
			return false
		}
	}
	return true
}

func spawnFailure(err error) bool {
	var pathError *os.PathError
	if errors.As(err, &pathError) {
		return true
	}
	var execError *exec.Error
	if errors.As(err, &execError) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "spawn")
}
