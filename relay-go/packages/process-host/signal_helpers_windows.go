//go:build windows

package processhost

import (
	"os"
	"syscall"
)

func terminateSignal() os.Signal { return syscall.SIGTERM }

func syscallKill() os.Signal { return os.Kill }

func osSignalName(signal os.Signal) string {
	if signal == os.Kill {
		return "SIGKILL"
	}
	if signal == os.Interrupt {
		return "SIGINT"
	}
	return "SIGTERM"
}

// Windows only supports Kill and Interrupt; Node's kill uses TerminateProcess.
func signalProcessForDetached(process *os.Process, signal os.Signal) error {
	return process.Kill()
}
