//go:build !linux

package server

import "os"

// fileChangeIdentity has no portable change time off Linux, so nothing is cached there.
func fileChangeIdentity(os.FileInfo) (dev, ino uint64, ctime int64, ok bool) {
	return 0, 0, 0, false
}
