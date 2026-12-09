//go:build linux

package processhost

import "syscall"

// Chromium's kPresentation nice (base/threading/platform_thread_linux.cc).
const chromiumUIThreadNice = -8

// dropInheritedNiceBoost resets the nice value Electron's UI thread hands down.
func dropInheritedNiceBoost(pid int) {
	if pid == 0 {
		return
	}
	priority, err := syscall.Getpriority(syscall.PRIO_PROCESS, pid)
	if err != nil || priority != chromiumUIThreadNice {
		return
	}
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, pid, 0)
}
