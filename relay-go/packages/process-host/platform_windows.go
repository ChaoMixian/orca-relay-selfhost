//go:build windows

package processhost

import (
	"fmt"
	"os"
	"syscall"
)

func probeNativeFile(file string) probeResult {
	info, err := os.Stat(file)
	if err != nil {
		return nativeLookupRequired
	}
	if !info.Mode().IsRegular() {
		return nativeLookupRequired
	}
	// Node maps X_OK to F_OK on Windows; the successful stat is the access check.
	return probeResult{found: true, stamp: fileStamp(info)}
}

func currentPlatform() string { return platformName() }

func fileStamp(info os.FileInfo) string {
	// Windows has no meaningful dev/ino; size and timestamps identify replacement.
	return fmt.Sprintf("0:0:%d:%d:%d:%d", info.Size(), info.ModTime().UnixNano(), info.ModTime().UnixNano(), info.Mode())
}

func platformName() string { return "win32" }

func killProcessGroup(pid int, signal syscall.Signal) error {
	if process, err := os.FindProcess(pid); err == nil {
		return process.Kill()
	}
	return syscall.EWINDOWS
}

func processGroupExists(processGroupID int) bool {
	process, err := os.FindProcess(processGroupID)
	if err != nil {
		return false
	}
	// Windows has no POSIX groups; existence is the best available substitute.
	return process != nil
}
