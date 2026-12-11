//go:build linux

package updatetx

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// Spawn starts the supervisor in etc with args, in a session of its own so the restart it performs
// (or the package manager's) cannot take it down with the daemon, its output appended to LogFile.
func Spawn(etc string, args ...string) error {
	// The log has a fixed name under /tmp, which every local process may write to, and this is
	// root: a symlink planted at the name is not followed to whatever it points at. One found there
	// is removed and the log opened afresh.
	const flags = os.O_CREATE | os.O_APPEND | os.O_WRONLY | syscall.O_NOFOLLOW
	logf, err := os.OpenFile(LogFile, flags, 0o600)
	if err != nil {
		_ = os.Remove(LogFile)
		logf, err = os.OpenFile(LogFile, flags|os.O_EXCL, 0o600)
	}
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command("/bin/sh", append([]string{filepath.Join(etc, ScriptFile)}, args...)...)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }() // reaped while this process lives; reparented when it does not
	return nil
}
