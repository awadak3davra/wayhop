package core

import (
	"bytes"
	"context"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// looptables.go removes the routing state a sing-box that was SIGKILLed left behind.
//
// With auto_redirect sing-box adds `1: from all lookup <random table>` and fills that table with
// `local 127.0.0.1 dev <iface>` routes, one per interface. A clean exit removes both; a core killed
// after stopGrace, or by the daemon's death, leaves them, and every later start adds another rule that
// each packet then walks (seen on OpenWrt: seven after a few days). They are swept right before a
// start, and only while no sing-box process exists, so a live core's table is never taken.

const loopSweepLimit = 64

// leakedLoopRuleTables returns the tables named by rules of exactly the shape sing-box installs:
// priority 1, from all, a numeric table, nothing else.
func leakedLoopRuleTables(rules string) []string {
	var out []string
	for _, line := range strings.Split(rules, "\n") {
		f := strings.Fields(line)
		if len(f) != 5 || f[0] != "1:" || f[1] != "from" || f[2] != "all" || f[3] != "lookup" {
			continue
		}
		if n, err := strconv.ParseUint(f[4], 10, 32); err != nil || n < 1000 {
			continue // a named or low table is somebody's configuration
		}
		out = append(out, f[4])
	}
	return out
}

// onlyLoopbackLocals reports whether a table's listing holds nothing but `local 127.0.0.1 dev …`
// routes (an empty table counts: its interfaces went away with the core).
func onlyLoopbackLocals(routes string) bool {
	for _, line := range strings.Split(routes, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 4 || f[0] != "local" || f[1] != "127.0.0.1" || f[2] != "dev" {
			return false
		}
	}
	return true
}

// anyCoreProcess reports whether a process whose argv[0] is this core's binary exists (unknown = yes).
func anyCoreProcess(binBase string) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return true
	}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		data, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil || len(data) == 0 {
			continue
		}
		argv0 := data
		if i := bytes.IndexByte(data, 0); i >= 0 {
			argv0 = data[:i]
		}
		if filepath.Base(string(argv0)) == binBase {
			return true
		}
	}
	return false
}

// loopSweepRun runs `ip` (a seam for tests).
var loopSweepRun = func(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "ip", args...).Output()
	return string(out), err
}

// sweepLeakedLoopTables removes the leftover rules and their tables. Best-effort: any doubt leaves
// the state alone.
func sweepLeakedLoopTables(binBase string) {
	if runtime.GOOS != "linux" || anyCoreProcess(binBase) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	removed := sweepLoopTables(ctx)
	if removed > 0 {
		log.Printf("core: removed %d routing rule(s) an earlier sing-box left behind", removed)
	}
}

func sweepLoopTables(ctx context.Context) int {
	rules, err := loopSweepRun(ctx, "-4", "rule", "show")
	if err != nil {
		return 0
	}
	removed := 0
	for i, table := range leakedLoopRuleTables(rules) {
		if i >= loopSweepLimit {
			break
		}
		routes, err := loopSweepRun(ctx, "-4", "route", "show", "table", table)
		if err != nil || !onlyLoopbackLocals(routes) {
			continue
		}
		if _, err := loopSweepRun(ctx, "-4", "rule", "del", "priority", "1", "from", "all", "lookup", table); err != nil {
			continue
		}
		_, _ = loopSweepRun(ctx, "-4", "route", "flush", "table", table)
		removed++
	}
	return removed
}
