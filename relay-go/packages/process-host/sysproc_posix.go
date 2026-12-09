//go:build !windows

package processhost

import (
	"os"
	"os/exec"
	"syscall"
)

func terminateProcessDefault(process *os.Process) error {
	return process.Signal(syscall.SIGTERM)
}

func windowsPathExtensions(env map[string]string) []string { return nil }

func configureSysProcAttr(cmd *exec.Cmd, options SpawnOptions) {
	if options.Detached {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
}
