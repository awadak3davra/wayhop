package core

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// sidecore.go runs a second sing-box for one short errand of the daemon's own: a routing list's feed
// that has to go through a connection the running core does not carry (server/feedcore.go).
//
// It is not the supervised core and must never be taken for it. The daemon, the installers and the
// boot scripts tell a running core by its process name, by argv[0] or by the config path on its command
// line, so this one has none of the three: it runs under SideCoreName through a link, and reads its
// config from stdin. That also keeps the connection's keys off every disk, RAM ones included.

// SideCoreName is the process name of such a core.
const SideCoreName = "wayhop-feed"

// SideCore is one running errand core.
type SideCore struct {
	cmd  *exec.Cmd
	done chan struct{}
	log  *ringLog
	link string
	stop sync.Once
}

// StartSideCore starts bin with config on its stdin. dir is a private RAM directory for the link that
// gives the process its name; without one ("") only argv[0] is changed, since the flash is not written
// for this. The process dies with the daemon.
func StartSideCore(bin, dir string, config []byte) (*SideCore, error) {
	bin, err := exec.LookPath(Located(bin))
	if err != nil {
		return nil, fmt.Errorf("sing-box binary not found: %w", err)
	}
	if bin, err = filepath.Abs(bin); err != nil {
		return nil, err
	}
	c := &SideCore{done: make(chan struct{}), log: newRingLog(50)}
	run := bin
	if dir != "" {
		link := filepath.Join(dir, SideCoreName)
		_ = os.Remove(link) // a daemon that was killed left it
		if os.Symlink(bin, link) == nil {
			run, c.link = link, link
		}
	}
	c.cmd = exec.Command(run, "run", "-c", "stdin")
	c.cmd.Args[0] = SideCoreName
	c.cmd.Stdin = bytes.NewReader(config)
	// One small transfer: a tight collector keeps the heap at a few megabytes on a 256 MB router.
	c.cmd.Env = append(os.Environ(), "GOGC=50", "GOMEMLIMIT=40MiB")
	dieWithDaemon(c.cmd)
	w := &ansiStripWriter{w: c.log}
	c.cmd.Stdout, c.cmd.Stderr = w, w
	if err := c.cmd.Start(); err != nil {
		c.unlink()
		return nil, fmt.Errorf("start sing-box: %w", err)
	}
	go func() {
		_ = c.cmd.Wait()
		close(c.done)
	}()
	return c, nil
}

func (c *SideCore) unlink() {
	if c.link != "" {
		_ = os.Remove(c.link)
	}
}

// Alive reports whether the process still runs.
func (c *SideCore) Alive() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

// Stop ends the process at once. It has no TUN and no rule in the kernel, so there is nothing for it
// to put back.
func (c *SideCore) Stop() {
	c.stop.Do(func() {
		if err := c.cmd.Process.Kill(); err == nil || errors.Is(err, os.ErrProcessDone) {
			select {
			case <-c.done:
			case <-time.After(killGrace):
			}
		}
		c.unlink()
	})
}

// TakeLog returns what the core logged since the last call, addresses cut as LogLines cuts them.
func (c *SideCore) TakeLog() []string {
	c.log.mu.Lock()
	lines := c.log.lines
	c.log.lines, c.log.bytes = nil, 0
	c.log.mu.Unlock()
	for i, l := range lines {
		lines[i] = maskLinks(l)
	}
	return lines
}
