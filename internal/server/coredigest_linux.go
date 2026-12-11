//go:build linux

package server

import (
	"os"
	"syscall"
)

// fileChangeIdentity reads device, inode and change time from a Stat result. The conversions
// cover the 32-bit targets, where Dev and the timespec fields are narrower.
func fileChangeIdentity(fi os.FileInfo) (dev, ino uint64, ctime int64, ok bool) {
	st, isStat := fi.Sys().(*syscall.Stat_t)
	if !isStat || st == nil {
		return 0, 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino), st.Ctim.Nano(), true
}
