//go:build linux

package processhost

import (
	"fmt"
	"os"
	"syscall"
	"time"
)

func fileStamp(info os.FileInfo) string {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Sprintf("0:0:%d:%d:%d:%d", info.Size(), info.ModTime().UnixMilli(), info.ModTime().UnixMilli(), info.Mode())
	}
	mtime := time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec).UnixMilli()
	ctime := time.Unix(stat.Ctim.Sec, stat.Ctim.Nsec).UnixMilli()
	return fmt.Sprintf("%d:%d:%d:%d:%d:%d", stat.Dev, stat.Ino, stat.Size, mtime, ctime, stat.Mode)
}

func platformName() string { return "linux" }
