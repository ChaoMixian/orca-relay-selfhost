//go:build !windows

package processhost

import "os/exec"

// configureHideWindow is a no-op off Windows.
func configureHideWindow(cmd *exec.Cmd) {}

// adjustTaskkillPriority is best effort and only meaningful on Windows.
func adjustTaskkillPriority(pid int) {}
