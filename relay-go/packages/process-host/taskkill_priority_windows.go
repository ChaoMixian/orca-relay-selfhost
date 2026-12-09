//go:build windows

package processhost

import (
	"os/exec"
	"syscall"
)

func configureHideWindow(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
}

var (
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procGetPriorityClass = kernel32.NewProc("GetPriorityClass")
	procSetPriorityClass = kernel32.NewProc("SetPriorityClass")
)

const normalPriorityClass = 0x00000020

// adjustTaskkillPriority resets a higher-than-normal taskkill priority so tree
// termination does not inherit a background caller's scheduling penalty.
func adjustTaskkillPriority(pid int) {
	if pid == 0 {
		return
	}
	handle, err := syscall.OpenProcess(0x0400|0x0200, false, uint32(pid))
	if err != nil {
		return
	}
	defer syscall.CloseHandle(handle)
	class, _, err := procGetPriorityClass.Call(uintptr(handle))
	if err != nil || class == 0 {
		return
	}
	if class > normalPriorityClass {
		_, _, _ = procSetPriorityClass.Call(uintptr(handle), normalPriorityClass)
	}
}
