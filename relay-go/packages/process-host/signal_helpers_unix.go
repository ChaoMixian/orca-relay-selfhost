//go:build !windows

package processhost

import (
	"os"
	"syscall"
)

func terminateSignal() os.Signal { return syscall.SIGTERM }

func syscallKill() os.Signal { return syscall.SIGKILL }

func osSignalName(signal os.Signal) string {
	if converted, ok := signal.(syscall.Signal); ok {
		return signalName(converted)
	}
	return "SIGTERM"
}

func signalProcessForDetached(process *os.Process, signal os.Signal) error {
	return process.Signal(signal)
}
