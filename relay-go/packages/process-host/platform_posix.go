//go:build darwin || linux

package processhost

import (
	"errors"
	"os"
	"syscall"
)

func probeNativeFile(file string) probeResult {
	info, err := os.Stat(file)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
			return probeResult{}
		}
		return nativeLookupRequired
	}
	if !info.Mode().IsRegular() {
		return nativeLookupRequired
	}
	if err := syscall.Access(file, accessExecute); err != nil {
		return nativeLookupRequired
	}
	return probeResult{found: true, stamp: fileStamp(info)}
}

const accessExecute = 1 // X_OK

func currentPlatform() string { return platformName() }

// killProcessGroup signals an entire POSIX process group.
func killProcessGroup(pid int, signal syscall.Signal) error {
	return syscall.Kill(-pid, signal)
}

// processGroupExists reports whether a POSIX process group still exists.
func processGroupExists(processGroupID int) bool {
	err := syscall.Kill(-processGroupID, 0)
	return err == nil || !errors.Is(err, syscall.ESRCH)
}
