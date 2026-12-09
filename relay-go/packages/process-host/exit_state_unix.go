//go:build !windows

package processhost

import (
	"os"
	"syscall"
)

// exitState maps a waited process state to Node's code/signal result.
func exitState(state *os.ProcessState, _ error) (*int, string) {
	if state == nil {
		return nil, ""
	}
	if status, ok := state.Sys().(syscall.WaitStatus); ok {
		if status.Signaled() {
			return nil, signalName(status.Signal())
		}
		if status.Exited() {
			return new(status.ExitStatus()), ""
		}
	}
	code := state.ExitCode()
	if code < 0 {
		return nil, ""
	}
	return new(code), ""
}
