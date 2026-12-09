//go:build darwin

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
	mtime := time.Unix(stat.Mtimespec.Sec, stat.Mtimespec.Nsec).UnixMilli()
	ctime := time.Unix(stat.Ctimespec.Sec, stat.Ctimespec.Nsec).UnixMilli()
	return fmt.Sprintf("%d:%d:%d:%d:%d:%d", stat.Dev, stat.Ino, stat.Size, mtime, ctime, stat.Mode)
}

func platformName() string { return "darwin" }
