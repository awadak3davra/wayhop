package pm

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// opkg locks its state for every command, `opkg list` included, and a second run does not wait for the
// first: it says "Could not lock" and ends. The panel asks about several components at once, so all but
// one of its questions failed. This process runs opkg one at a time, and gives a run somebody else
// started a moment to end.
var (
	opkgTurn     = make(chan struct{}, 1)
	opkgChanging atomic.Bool // the run that has the turn installs, removes or downloads

	opkgPause    = 200 * time.Millisecond
	opkgPatience = 3 * time.Second
)

// opkgLockHeld is in what opkg prints when another run has the lock. It has done nothing by then.
const opkgLockHeld = "Could not lock"

// runTool runs one command in dir, the current directory when that is empty.
func runTool(ctx context.Context, dir, name string, args ...string) (string, error) {
	run := func() (string, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if name != string(Opkg) {
		return run()
	}
	changes := opkgChanges(args)
	for waiting := true; waiting; {
		if !changes && opkgChanging.Load() {
			return run() // told "locked" at once: an install takes minutes, and a page waits for this answer
		}
		select {
		case opkgTurn <- struct{}{}:
			waiting = false
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(opkgPause):
		}
	}
	defer func() { <-opkgTurn }()
	if changes {
		opkgChanging.Store(true)
		defer opkgChanging.Store(false)
	}
	for until := time.Now().Add(opkgPatience); ; {
		out, err := run()
		if err == nil || !strings.Contains(out, opkgLockHeld) || time.Now().After(until) {
			return out, err
		}
		select {
		case <-ctx.Done():
			return out, err
		case <-time.After(opkgPause):
		}
	}
}

// opkgChanges says whether these arguments are more than a question.
func opkgChanges(args []string) bool {
	return !slices.Contains(args, "--noaction") && slices.ContainsFunc(args, func(a string) bool {
		return a == "install" || a == "remove" || a == "upgrade" || a == "update" || a == "download"
	})
}
