package processhost

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// startNativeCommand builds, configures, and starts a command.
func startNativeCommand(file string, args []string, options SpawnOptions) (*Child, *exec.Cmd, error) {
	executable := lookupExecutable(file, options.Env)
	var cmd *exec.Cmd
	if runtime.GOOS != "windows" && options.Env != nil && executable == file &&
		!strings.ContainsAny(file, `/\`) {
		// A supplied environment's PATH is authoritative. Constructing the command
		// directly prevents os/exec from re-resolving the bare name on the parent PATH.
		cmd = &exec.Cmd{Path: executable, Args: append([]string{executable}, args...)}
	} else {
		cmd = exec.Command(executable, args...)
	}
	if options.Argv0 != "" {
		cmd.Args[0] = options.Argv0
	}
	if options.Cwd != "" {
		cmd.Dir = options.Cwd
	}
	if options.Env != nil {
		cmd.Env = flattenEnv(options.Env)
	}
	stdio := options.Stdio
	if stdio == nil {
		stdio = &Stdio{Stdin: StdioPipe, Stdout: StdioPipe, Stderr: StdioPipe}
	}
	var stdin io.WriteCloser
	var stdout, stderr io.ReadCloser
	var parentFiles []*os.File
	var err error
	if stdio.Stdin == StdioPipe {
		var readEnd, writeEnd *os.File
		if readEnd, writeEnd, err = os.Pipe(); err != nil {
			return nil, cmd, err
		}
		cmd.Stdin = readEnd
		stdin = writeEnd
		parentFiles = append(parentFiles, readEnd)
	} else if stdio.Stdin == StdioInherit {
		cmd.Stdin = os.Stdin
	}
	if stdio.Stdout == StdioPipe {
		var readEnd, writeEnd *os.File
		if readEnd, writeEnd, err = os.Pipe(); err != nil {
			closePipes(stdin, stdout, stderr)
			closeAll(parentFiles)
			return nil, cmd, err
		}
		cmd.Stdout = writeEnd
		stdout = readEnd
		parentFiles = append(parentFiles, writeEnd)
	} else if stdio.Stdout == StdioInherit {
		cmd.Stdout = os.Stdout
	}
	if stdio.Stderr == StdioPipe {
		var readEnd, writeEnd *os.File
		if readEnd, writeEnd, err = os.Pipe(); err != nil {
			closePipes(stdin, stdout, stderr)
			closeAll(parentFiles)
			return nil, cmd, err
		}
		cmd.Stderr = writeEnd
		stderr = readEnd
		parentFiles = append(parentFiles, writeEnd)
	} else if stdio.Stderr == StdioInherit {
		cmd.Stderr = os.Stderr
	}
	configureSysProcAttr(cmd, options)
	if err := cmd.Start(); err != nil {
		closePipes(stdin, stdout, stderr)
		closeAll(parentFiles)
		return nil, cmd, err
	}
	// The child owns its dup of these ends once Start succeeds.
	closeAll(parentFiles)
	child := NewChild(cmd.Process.Pid, func(signal os.Signal) error {
		if signal == nil {
			return terminateProcessDefault(cmd.Process)
		}
		return cmd.Process.Signal(signal)
	})
	child.stdin = stdin
	child.stdout = stdout
	child.stderr = stderr
	child.setCmd(cmd)
	return child, cmd, nil
}

func closeAll(files []*os.File) {
	for _, file := range files {
		if file != nil {
			_ = file.Close()
		}
	}
}

func closePipes(stdin io.WriteCloser, stdout, stderr io.ReadCloser) {
	if stdin != nil {
		_ = stdin.Close()
	}
	if stdout != nil {
		_ = stdout.Close()
	}
	if stderr != nil {
		_ = stderr.Close()
	}
}

// isExecutableFile mirrors execvp: a regular file with an execute bit on POSIX,
// and mere existence on Windows where execute bits are not meaningful.
func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return info.Mode().Perm()&0o111 != 0
}

// lookupExecutable resolves bare program names against the supplied environment's
// PATH (libuv does not use the parent PATH when an environment is supplied).
func lookupExecutable(program string, env map[string]string) string {
	if strings.ContainsAny(program, `/\`) {
		return program
	}
	pathValue := os.Getenv("PATH")
	if env != nil {
		if value, ok := envLookup(env, "PATH"); ok {
			pathValue = value
		} else {
			pathValue = ""
		}
	}
	extensions := []string{""}
	if runtime.GOOS == "windows" {
		extensions = windowsPathExtensions(env)
	}
	for _, directory := range filepath.SplitList(pathValue) {
		if directory == "" {
			directory = "."
		}
		for _, extension := range extensions {
			candidate := filepath.Join(directory, program+extension)
			if isExecutableFile(candidate) {
				return candidate
			}
		}
	}
	return program
}
