//go:build unix

package updatetx

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// The pid file is a fixed name in /tmp. What is not a regular file of the daemon's own user is not the
// supervisor's: a symlink to a file naming a live process, and a FIFO, which must not hang the check.
// (Another user's file cannot be made without root; the same test decides it.)
func TestSupervisorAliveTrustsOnlyItsOwnRegularFile(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "live")
	if err := os.WriteFile(live, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, alive := SupervisorAlive(live); !alive {
		t.Fatal("the daemon's own pid file reads as no supervisor")
	}
	link := filepath.Join(dir, "link.pid")
	if err := os.Symlink(live, link); err != nil {
		t.Fatal(err)
	}
	if _, alive := SupervisorAlive(link); alive {
		t.Error("a symlink under the pid file's name reads as a live supervisor")
	}
	fifo := filepath.Join(dir, "fifo.pid")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	done := make(chan bool, 1)
	go func() {
		_, alive := SupervisorAlive(fifo)
		done <- alive
	}()
	select {
	case alive := <-done:
		if alive {
			t.Error("a FIFO under the pid file's name reads as a live supervisor")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO under the pid file's name hangs the check")
	}
}
