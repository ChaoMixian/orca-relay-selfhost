package processhost

import (
	"errors"
	"sync"
)

// WSLNotInstalledCode is the ENOENT-shaped code used when WSL is latched absent.
const WSLNotInstalledCode = "ENOENT"

var (
	wslLatchMu      sync.Mutex
	wslNotInstalled bool
)

// WSLNotInstalledError is returned before a wsl.exe spawn on a host with no WSL.
type WSLNotInstalledError struct{}

func (e *WSLNotInstalledError) Error() string { return "wsl.exe not spawned: WSL is not installed" }

// Code reports the stable error code.
func (e *WSLNotInstalledError) Code() string { return WSLNotInstalledCode }

// LatchWSLNotInstalled records that WSL is absent for the rest of the process.
func LatchWSLNotInstalled() {
	wslLatchMu.Lock()
	wslNotInstalled = true
	wslLatchMu.Unlock()
}

// IsWSLNotInstalledLatched reports whether WSL was latched absent.
func IsWSLNotInstalledLatched() bool {
	wslLatchMu.Lock()
	defer wslLatchMu.Unlock()
	return wslNotInstalled
}

// AssertWSLNotLatchedAbsent throws an ENOENT before a wsl.exe spawn.
func AssertWSLNotLatchedAbsent(program string) error {
	wslLatchMu.Lock()
	latched := wslNotInstalled
	wslLatchMu.Unlock()
	if latched && isWSLProgram(program) {
		return &WSLNotInstalledError{}
	}
	return nil
}

// IsWSLNotInstalledError reports whether err is the latch error.
func IsWSLNotInstalledError(err error) bool {
	var target *WSLNotInstalledError
	return errors.As(err, &target)
}

// IsWSLDistroError reports whether err is a distro-allowlist refusal.
func IsWSLDistroError(err error) bool {
	var target *WSLDistroError
	return errors.As(err, &target)
}
