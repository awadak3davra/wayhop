//go:build unix

package updatetx

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// readOwnFile reads the start of path when it is a regular file of this user. The pid file lives in
// /tmp, where anyone can create a file: one that another user planted is not the supervisor's (the
// sticky bit keeps others from replacing the supervisor's own), a symlink is not followed, and a FIFO
// is neither opened blocking nor read.
func readOwnFile(path string) ([]byte, bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, 64))
	return b, err == nil
}

// processAlive is `kill -0 pid`: no signal is sent, only whether one could be. EPERM means the
// process exists under another user.
func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
