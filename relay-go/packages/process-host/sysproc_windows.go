//go:build windows

package processhost

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
)

func terminateProcessDefault(process *os.Process) error {
	return process.Kill()
}

func windowsPathExtensions(env map[string]string) []string {
	value := defaultPathExt
	if env != nil {
		if key, ok := firstEnvKey(env, "PATHEXT"); ok && env[key] != "" {
			value = env[key]
		}
	}
	extensions := make([]string, 0)
	for _, extension := range strings.Split(value, ";") {
		extension = strings.TrimSpace(extension)
		if extension != "" {
			extensions = append(extensions, extension)
		}
	}
	if len(extensions) == 0 {
		extensions = []string{""}
	}
	return extensions
}

func configureSysProcAttr(cmd *exec.Cmd, options SpawnOptions) {
	attr := &syscall.SysProcAttr{HideWindow: options.WindowsHide}
	if options.Detached {
		// libuv's UV_PROCESS_DETACHED: own console and process group.
		attr.CreationFlags |= 0x00000008 | 0x00000200
	}
	if options.WindowsVerbatimArguments {
		commandLine := cmd.Path
		for _, arg := range cmd.Args[1:] {
			commandLine += " " + arg
		}
		attr.CmdLine = commandLine
	}
	cmd.SysProcAttr = attr
}
