package pbr

import (
	"errors"
	"strings"
	"testing"
)

func TestKimiD7RetireRemovesInterruptedStage(t *testing.T) {
	stage := []string{
		"while iptables -t mangle -D PREROUTING -j WR_PREROUTING_S 2>/dev/null; do :; done\n",
		"iptables -t mangle -F WR_PREROUTING_S 2>/dev/null || true\n",
		"iptables -t mangle -X WR_PREROUTING_S 2>/dev/null || true\n",
	}
	// The next run's iptables-restore succeeds, so it never enters the fallback: the daemon runs the
	// program's staging cleanup (StageCleanup) before an Apply instead.
	var b strings.Builder
	writeMangleChain(&b, "iptables", "PREROUTING", "", "WR_PREROUTING", []string{"-j MARK --set-xmark 0x10000/0xff0000"})
	got := StageCleanup(b.String())
	if got != strings.Join(stage, "") {
		t.Errorf("StageCleanup = %q, want %q", got, strings.Join(stage, ""))
	}
}

func TestKimiD7PruneSkipsDroppedSets(t *testing.T) {
	previous := "create wr_gone_4 hash:net maxelem 1024 -exist\n" +
		"add wr_gone_4 old -exist\n" +
		"create wr_keep_4 hash:net maxelem 1024 -exist\n" +
		"add wr_keep_4 old -exist\n"
	target := "create wr_keep_4 hash:net maxelem 1024 -exist\n" +
		"add wr_keep_4 new -exist\n"
	removals := IpsetRestoreRemovals(previous, target)

	// After a reboot, or after partial drift, the previous plane's dropped set is absent. Model
	// ipset's fatal delete from a missing set; only the surviving set accepts removals.
	live := map[string]bool{"wr_keep_4": true}
	run := func(stream string) error {
		for _, line := range strings.Split(stream, "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "del" && !live[f[1]] {
				return errors.New("set does not exist")
			}
		}
		return nil
	}
	if err := run(removals); err != nil {
		t.Fatalf("pruning fails before retirement can remove the dropped set: %v; stream:\n%s", err, removals)
	}
}

func TestKimiD7ResizeCleansSwappedTemp(t *testing.T) {
	stream := "create wr_list_a_4 hash:net family inet maxelem 1024 -exist\n"
	live := ParseIpsetHeaders("Name: wr_list_a_4\n" +
		"Type: hash:net\n" +
		"Header: family inet maxelem 1024\n\n" +
		"Name: wh_rsz_0\n" +
		"Type: hash:net\n" +
		"Header: family inet maxelem 2048\n")
	_, temps := IpsetResizeRestore(stream, live)
	// The caller destroys precisely this returned list. A stop after swap but before destroy leaves
	// wh_rsz_0 holding the old set; the next run currently returns no temps and leaks it forever.
	if len(temps) != 1 || temps[0] != IpsetResizeTempPrefix+"0" {
		t.Fatalf("cleanup temps = %v, want the stale post-swap temp", temps)
	}
}
