package server

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// The holding teardown leaves the files the hold reads after a reboot: the learned addresses and the
// restore file. It deleted the learned file its caller had just written.
func TestHoldingTeardownKeepsTheHoldsFiles(t *testing.T) {
	_, rev, _, _ := keeneticOffServer(t)
	k := rev.Materialization.Kernel
	var removed []string
	old := keeneticRemoveFile
	keeneticRemoveFile = func(p string) error { removed = append(removed, p); return nil }
	t.Cleanup(func() { keeneticRemoveFile = old })
	adapter, err := newExactKeeneticKernelAdapter(*k.Ipset)
	if err != nil {
		t.Fatal(err)
	}
	_ = adapter.teardownHolding(context.Background(), *k.Ipset, k.Plan) // the program itself needs a router
	if slices.Contains(removed, ksLearnedPath) || slices.Contains(removed, keeneticPBRRestorePath) {
		t.Fatalf("the hold's files were removed: %v", removed)
	}
	if !slices.Contains(removed, keeneticPBRHookPath) || !slices.Contains(removed, keeneticPBRDnsmasqConfPath) {
		t.Fatalf("the plane's hook and dnsmasq file must go: %v", removed)
	}
	removed = nil
	_ = adapter.teardownSparing(context.Background(), *k.Ipset, nil)
	if !slices.Contains(removed, ksLearnedPath) || !slices.Contains(removed, keeneticPBRRestorePath) {
		t.Fatalf("a teardown without a hold keeps nothing: %v", removed)
	}
}

// offHoldServer is keeneticOffServer with a rule list and interfaces the test can change.
func offHoldServer(t *testing.T) (s *Server, rev *appliedRevision, ops applyExecOps, rules, ifaces *string, programs *[]string) {
	t.Helper()
	s, rev, _, ops = keeneticOffServer(t)
	rules, ifaces, programs = new(string), new(string), new([]string)
	*rules, *ifaces = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n", "br0"
	s.ksb.readRules = func(context.Context, executionKernelIpsetArtifactV1) (string, error) { return *rules, nil }
	s.ksb.probeIfaces = func() []string { return strings.Fields(*ifaces) }
	s.ksb.runRules = func(_ context.Context, _ executionKernelIpsetArtifactV1, program string) error {
		*programs = append(*programs, program)
		return nil
	}
	return s, rev, ops, rules, ifaces, programs
}

// KeeneticOS: switching routing off with a kill switch on leaves a hook with the backstop alone, so a
// reboot holds from NDM's first firewall build and not only once WayHop has started. It is the off
// state's own (no orphan), and goes when routing is on without a KeeneticOS plane.
func TestKeeneticRoutingOffLeavesABootHook(t *testing.T) {
	s, rev, ops, _, _, _ := offHoldServer(t)
	rev.Materialization.Kernel.Ipset.FillTool = "/opt/sbin/wayhop"
	s.ksb.ready = filepath.Join(t.TempDir(), "ready")
	if held, err := removeRouting(context.Background(), ops, rev); err != nil || !held {
		t.Fatalf("held=%v err=%v", held, err)
	}
	// Without the stamp NDM's next run of the hook would take it for a boot and hold everything.
	if _, err := os.Stat(s.ksb.ready); err != nil {
		t.Fatalf("the hold is in place and the boot hold is not released: %v", err)
	}
	hook, err := os.ReadFile(s.ksb.hookPath)
	if err != nil {
		t.Fatalf("no boot hook for the hold: %v", err)
	}
	for _, want := range []string{offHoldHookMark, "ip rule add iif br0 fwmark", "blackhole default table 407", "-static " + keeneticPBRRestorePath, "-learned " + ksLearnedPath} {
		if !strings.Contains(string(hook), want) {
			t.Fatalf("the hook lacks %q:\n%s", want, hook)
		}
	}
	for _, no := range []string{"-j MARK", "--dport 53", "ipset restore", "MASQUERADE"} {
		if strings.Contains(string(hook), no) {
			t.Fatalf("the hold's hook puts back more than the hold (%q)", no)
		}
	}
	restore, err := os.ReadFile(s.ksb.hookPath + ".ipset")
	if err != nil || !strings.Contains(string(restore), "149.154.160.0/20") {
		t.Fatalf("the restore file the fill reads: %v", err)
	}
	// Boot, or a restart of the daemon: the same file, not written again.
	st, _ := os.Stat(s.ksb.hookPath)
	if _, err := removeRouting(context.Background(), ops, rev); err != nil {
		t.Fatal(err)
	}
	if now, err := os.Stat(s.ksb.hookPath); err != nil || !now.ModTime().Equal(st.ModTime()) {
		t.Fatalf("the unchanged hook was written again (%v)", err)
	}
	// Switched off over a first Test: nothing committed, the off record alone owns the hook.
	setRoutingOff(s, nil)
	if s.ksBootStatus().OrphanHook {
		t.Fatal("the hold's hook is reported as owned by nobody")
	}
	s.releaseKillSwitchOffHold(context.Background(), &routingOffRecord{KillSwitchHeld: true, Leftover: rev}, nil)
	for _, p := range []string{s.ksb.hookPath, s.ksb.hookPath + ".ipset"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s outlived the hold: %v", p, err)
		}
	}
	// A plane's own hook is never the hold's.
	_ = os.WriteFile(s.ksb.hookPath, []byte("#!/opt/bin/sh\n"), 0o755)
	s.removeOffHoldHook()
	if _, err := os.Stat(s.ksb.hookPath); err != nil {
		t.Fatalf("a plane's hook was removed: %v", err)
	}
}

// The hold's hook as NDM runs it at boot: the broad hold, the backstop's rules, the fill, and no
// iptables or ipset at all.
func TestKeeneticOffHoldHookRuns(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh to run the hook with")
	}
	tools, dir := keeneticHookShims(t, sh)
	if err := os.WriteFile(filepath.Join(dir.native, "wayhop"), []byte("#!/bin/sh\necho \"wayhop $*\" >> \"$QA_LOG\"\n: > "+dir.sh+"/ready\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	plan := ksPlan(t, nil)
	io := keeneticPBROptions("eth3")
	io.LANIfaces = []string{"br0"}
	io.BootRestore, io.BackstopReady, io.BootLearned = dir.sh+"/policy.ipset", dir.sh+"/ready", dir.sh+"/learned.ipset"
	io.FillTool, io.BootHoldLift = dir.sh+"/wayhop", 0
	art, err := buildKeeneticKernelIpsetArtifact(plan, exactKernelOptions(), io, tools)
	if err != nil {
		t.Fatal(err)
	}
	preamble, err := keeneticPBRPreamble(*art)
	if err != nil {
		t.Fatal(err)
	}
	hook, err := renderKeeneticPBRHook([]byte(offHoldHookMark + "\n" + preamble + plan.RenderKeeneticOffHold(exactKernelOptions(), io)))
	if err != nil {
		t.Fatal(err)
	}
	calls := runKeeneticHook(t, sh, dir, hook, "mangle", "iptables")
	idx := func(part string) int {
		return slices.IndexFunc(calls, func(c string) bool { return strings.Contains(c, part) })
	}
	hold, rule, fill := idx("route replace blackhole default table 407"), idx("rule add iif br0 fwmark"), idx("wayhop backstop-fill")
	if hold < 0 || rule < hold || fill < rule {
		t.Fatalf("hold@%d rule@%d fill@%d\n%q", hold, rule, fill, calls)
	}
	if idx("restore") >= 0 || idx("-t mangle") >= 0 || idx("-t nat") >= 0 {
		t.Fatalf("the hold's hook touched the sets or the firewall: %q", calls)
	}
}

// While routing is off, a policy or an interface NDM adds is covered as the mirror does while it is on,
// and the boot hook says the same.
func TestKeeneticRoutingOffFollowsNewPoliciesAndInterfaces(t *testing.T) {
	s, rev, ops, rules, ifaces, programs := offHoldServer(t)
	stubOffKeepLookup(t, nil)
	if _, err := removeRouting(context.Background(), ops, rev); err != nil {
		t.Fatal(err)
	}
	setRoutingOff(s, rev)
	*programs = nil
	s.offKeepOnce(context.Background())
	if len(*programs) != 0 {
		t.Fatalf("nothing changed, and rules were written: %q", *programs)
	}
	*rules += "100:\tfrom all fwmark 0xffffaaa lookup 42\n"
	*ifaces = "br0 br1"
	s.offKeepOnce(context.Background())
	all := strings.Join(*programs, "\n")
	if !strings.Contains(all, "priority 99") {
		t.Fatalf("the hold stayed behind the new policy's rule: %q", all)
	}
	if !strings.Contains(all, "iif br1 ") {
		t.Fatalf("the new interface is not held: %q", all)
	}
	hook, _ := os.ReadFile(s.ksb.hookPath)
	if !strings.Contains(string(hook), "iif br1 ") || !strings.Contains(string(hook), "priority 99") {
		t.Fatalf("the boot hook was left behind:\n%s", hook)
	}
}

// The boot fill is complete only with a whole restore file of its own configuration. An Apply cut
// between that file and the hook left the old hook with a file that lacks its list: the fill said
// complete and took the broad hold away with nothing of the list in the table.
func TestBackstopFillRefusesAnotherConfigurationsFile(t *testing.T) {
	hold := netip.MustParsePrefix("0.0.0.0/0")
	fill := func(file []byte, sets, domains []string, learned string) int {
		p := filepath.Join(t.TempDir(), "policy.ipset")
		if err := os.WriteFile(p, file, 0o644); err != nil {
			t.Fatal(err)
		}
		table := &fakeRouteTable{routes: map[netip.Prefix]bool{hold: true}}
		ready := filepath.Join(t.TempDir(), "ready")
		code := runBackstopFill(table, ready, gatherFill(p, learned, sets, domains), &strings.Builder{})
		if _, err := os.Stat(ready); (err == nil) != (code == 0) || table.routes[hold] != (code != 0) {
			t.Fatalf("code %d, ready stamp %v, broad hold %v", code, err == nil, table.routes[hold])
		}
		return code
	}
	artifact := func(dynamic bool, mutate func(*model.Profile)) (*executionKernelIpsetArtifactV1, pbr.Backstop) {
		plan, io := ksPlan(t, mutate), keeneticPBROptions("eth3")
		io.LANIfaces, io.KillSwitchDNS, io.DynamicDomainSets = []string{"br0"}, "127.0.0.1#5353", dynamic
		art, err := buildKeeneticKernelIpsetArtifact(plan, exactKernelOptions(), io, keeneticPBRTestTools())
		if err != nil {
			t.Fatal(err)
		}
		return art, plan.KillSwitchBackstop(io)
	}
	learned := filepath.Join(t.TempDir(), "learned.ipset")
	_ = os.WriteFile(learned, renderLearned(nil, 10, 1<<10), 0o644)
	for _, dynamic := range []bool{false, true} {
		art, bs := artifact(dynamic, nil)
		sets := append(append([]string(nil), bs.ZoneSets4...), bs.ZoneSets6...)
		domains := append(append([]string(nil), bs.Sets4...), bs.Sets6...)
		if code := fill(keeneticBootRestoreFile(*art), sets, domains, learned); code != 0 {
			t.Fatalf("dynamic=%v: the plane's own file is refused (code %d)", dynamic, code)
		}
		other, _ := artifact(dynamic, func(p *model.Profile) { p.RoutingLists = p.RoutingLists[1:] })
		if code := fill(keeneticBootRestoreFile(*other), sets, domains, learned); code != ksFillPartial {
			t.Fatalf("dynamic=%v: a file without the list was taken as complete (code %d)", dynamic, code)
		}
	}
	art, bs := artifact(false, nil)
	whole := string(keeneticBootRestoreFile(*art))
	cut := strings.Replace(whole, "add wr_list_tg_4 149.154.160.0/20 -exist\n", "", 1)
	if cut == whole {
		t.Fatalf("setup: no such line in\n%s", whole)
	}
	if code := fill([]byte(cut), bs.ZoneSets4, nil, ""); code != ksFillPartial {
		t.Fatalf("a file with fewer entries than its header says was taken as complete (code %d)", code)
	}
}

// The first sync of a process keeps what the table holds when a set cannot be read: the boot fill's
// learned addresses were deleted, because the daemon had not read the table yet.
func TestFirstBackstopSyncKeepsLearnedRoutesOfAnUnreadableSet(t *testing.T) {
	s, table, _ := mirrorServer(t)
	learned := netip.MustParsePrefix("198.51.100.7/32")
	table.routes[learned] = true
	plan, io := ksPlan(t, nil), keeneticPBROptions("eth3")
	read := func(context.Context, string) ([]netip.Prefix, error) { return nil, errors.New("no such set") }
	if err := s.ksb.sync(context.Background(), plan, io, read, 1000, false, true); err != nil {
		t.Fatal(err)
	}
	if !table.routes[learned] || !table.routes[netip.MustParsePrefix("149.154.160.0/20")] {
		t.Fatalf("routes: %v", table.routes)
	}
}
