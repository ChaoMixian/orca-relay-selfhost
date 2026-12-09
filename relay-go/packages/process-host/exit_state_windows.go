//go:build windows

package processhost

import "os"

// exitState maps a waited process state to Node's code/signal result.
func exitState(state *os.ProcessState, waitErr error) (*int, string) {
	if state == nil {
		return nil, ""
	}
	code := state.ExitCode()
	if code < 0 {
		return nil, ""
	}
	return new(code), ""
}
