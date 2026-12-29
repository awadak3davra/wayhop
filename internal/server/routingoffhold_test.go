package server

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/rtblackhole"
)

// Routing off with a kill switch on keeps the kill-switched lists blocked (hunt 3A, F3). The switch
// says so, uses the holding teardown, installs the hold after every plane is down, and switching on
// works as before. Uninstall keeps nothing.
func TestRoutingOffWithAKillSwitchHoldsAndSaysSo(t *testing.T) {
	s, fake, _ := routingtest_server(t)
	committed := *s.committedRevision()
	committed.Materialization.Kernel.Plan = &pbr.Plan{}
	s.recordApplied(true, &committed)
	ops := *s.execOps
	ops.killSwitchOffHold = func(k executionKernelArtifactV1) *killSwitchOffHold {
		return &killSwitchOffHold{
			teardown: func(context.Context, executionKernelArtifactV1) error {
				fake.record("kernelTeardown:holding")
				return nil
			},
			install: func(context.Context) error { fake.record("hold:install"); return nil },
		}
	}
	s.execOps = &ops
	fake.reset()

	view, err := s.setRouting(context.Background(), false, routingByPanel)
	if err != nil {
		t.Fatalf("switch off: %v", err)
	}
	calls := fake.snapshot()
	if !routingtest_has(calls, "kernelTeardown:holding") || routingtest_has(calls, "kernelTeardown") {
		t.Fatalf("the plane was not taken down with the holding teardown: %v", calls)
	}
	install, native := slices.Index(calls, "hold:install"), slices.Index(calls, "nativeRoutingOff")
	if install < 0 || install < native {
		t.Fatalf("the hold was not installed after every plane went: %v", calls)
	}
	if view.Enabled || !view.KillSwitchHeld || view.Note != killSwitchOffNote {
		t.Fatalf("the answer does not say the kill-switched lists stay blocked: %+v", view)
	}
	if off := s.routingOffRecord(); off == nil || !off.KillSwitchHeld {
		t.Fatalf("record = %+v", off)
	}
	// A daemon restarted while off still knows (the boot re-assertion keeps it).
	if fresh := (&Server{cfg: s.cfg, applyStateDir: s.applyStateDir}); !fresh.routingOffRecord().KillSwitchHeld {
		t.Fatal("the hold did not reach the record on disk")
	}

	if _, err := s.setRouting(context.Background(), true, routingByPanel); err != nil {
		t.Fatalf("switch on: %v", err)
	}
	if s.routingIsOff() || s.routingSwitchView().KillSwitchHeld {
		t.Fatalf("still off, or still says held: %+v", s.routingSwitchView())
	}

	// Uninstall: WayHop is leaving, nothing of it stays.
	fake.reset()
	view, err = s.setRouting(context.Background(), false, routingByUninstall)
	if err != nil {
		t.Fatalf("uninstall off: %v", err)
	}
	calls = fake.snapshot()
	if routingtest_has(calls, "kernelTeardown:holding") || routingtest_has(calls, "hold:install") || !routingtest_has(calls, "kernelTeardown") || view.KillSwitchHeld {
		t.Fatalf("uninstall kept the hold: %v %+v", calls, view)
	}
}

// Without a kill switch nothing extra stays: the plain teardown, no hold, the answer as before.
func TestRoutingOffWithoutAKillSwitchKeepsNothing(t *testing.T) {
	s, fake, _ := routingtest_server(t)
	committed := *s.committedRevision()
	committed.Materialization.Kernel.Plan = &pbr.Plan{}
	s.recordApplied(true, &committed)
	ops := *s.execOps
	ops.killSwitchOffHold = func(executionKernelArtifactV1) *killSwitchOffHold { return nil }
	s.execOps = &ops
	fake.reset()
	view, err := s.setRouting(context.Background(), false, routingByPanel)
	if err != nil {
		t.Fatalf("switch off: %v", err)
	}
	if calls := fake.snapshot(); !routingtest_has(calls, "kernelTeardown") || view.KillSwitchHeld || view.Note != "" {
		t.Fatalf("calls %v view %+v", calls, view)
	}
}

// KeeneticOS: the plane goes without the backstop's lines, and the hold writes the backstop's rules
// and static prefixes, keeping the addresses already learned for kill-switched names. Without a kill
// switch the plain teardown runs and the backstop table is emptied.
func TestKeeneticRoutingOffKeepsTheBackstop(t *testing.T) {
	s, _, _ := fastSyncServer(t)
	s.ksb.ready = filepath.Join(t.TempDir(), "ready")
	learned := netip.MustParsePrefix("198.51.100.1/32")
	table := &fakeRouteTable{routes: map[netip.Prefix]bool{learned: true}}
	s.ksb.open = func(int) (rtblackhole.Table, error) { return table, nil }
	s.ksb.probeIfaces = func() []string { return []string{"br0"} }
	var rules []string
	s.ksb.runRules = func(_ context.Context, _ executionKernelIpsetArtifactV1, program string) error {
		rules = append(rules, program)
		return nil
	}
	ran := ""
	oldRun, oldHold := keeneticTeardownRun, keeneticTeardownHoldRun
	keeneticTeardownRun = func(context.Context, *exactKeeneticKernelAdapter, executionKernelIpsetArtifactV1, []byte) error {
		ran = "plain"
		return nil
	}
	keeneticTeardownHoldRun = func(_ context.Context, _ *exactKeeneticKernelAdapter, a executionKernelIpsetArtifactV1, plan *pbr.Plan) error {
		ran = "holding"
		if _, kept := keeneticTeardownProgramHolding(a, plan); !kept {
			t.Error("the backstop's teardown was not found in the program")
		}
		return nil
	}
	t.Cleanup(func() { keeneticTeardownRun, keeneticTeardownHoldRun = oldRun, oldHold })

	rev := func(plan *pbr.Plan) *appliedRevision {
		io := keeneticPBROptions("eth3")
		io.LANIfaces, io.KillSwitchDNS = []string{"br0"}, "127.0.0.1#5353"
		art, err := buildKeeneticKernelIpsetArtifact(plan, exactKernelOptions(), io, keeneticPBRTestTools())
		if err != nil {
			t.Fatal(err)
		}
		r := &appliedRevision{Rev: "r1"}
		r.Materialization.SchemaVersion = ExecutionSnapshotSchemaV1
		r.Materialization.Kernel = executionKernelArtifactV1{Action: ExecutionEnsurePresent, Ipset: art, Plan: plan}
		return r
	}
	ops := applyExecOps{
		core:              func(context.Context, executionCoreArtifactV1) error { return nil },
		kernelTeardown:    s.kernelTeardown,
		resolverReload:    func(context.Context, executionKernelArtifactV1) error { return nil },
		killSwitchOffHold: s.killSwitchOffHoldFor,
	}
	backstop := fmt.Sprintf("table %d", pbr.BackstopTable(pbr.Options{}))

	killSwitched := rev(ksPlan(t, nil))
	program, kept := keeneticTeardownProgramHolding(*killSwitched.Materialization.Kernel.Ipset, killSwitched.Materialization.Kernel.Plan)
	full := keeneticTeardownProgram(*killSwitched.Materialization.Kernel.Ipset)
	if !kept || strings.Contains(program, backstop) || !strings.Contains(full, backstop) || !strings.Contains(program, "ipset destroy") {
		t.Fatalf("the holding teardown must be the plane's own without the backstop's lines:\n%s", program)
	}
	held, err := removeRouting(context.Background(), ops, killSwitched)
	if err != nil || !held || ran != "holding" {
		t.Fatalf("held=%v ran=%q err=%v", held, ran, err)
	}
	if len(rules) != 1 || !strings.Contains(rules[0], "rule add iif br0 fwmark") || !strings.Contains(rules[0], backstop) {
		t.Fatalf("the backstop's rules were not written: %q", rules)
	}
	for _, p := range []string{"149.154.160.0/20", "2001:67c:4e8::/48", learned.String()} {
		if !table.routes[netip.MustParsePrefix(p)] {
			t.Fatalf("%s is not held: %v", p, table.routes)
		}
	}

	// No kill switch: the plane goes whole, and so does the table.
	rules, ran = nil, ""
	plain := rev(ksPlan(t, func(p *model.Profile) { p.Groups[0].KillSwitch = false }))
	held, err = removeRouting(context.Background(), ops, plain)
	if err != nil || held || ran != "plain" || len(rules) != 0 || len(table.routes) != 0 {
		t.Fatalf("held=%v ran=%q rules=%q routes=%v err=%v", held, ran, rules, table.routes, err)
	}

	// Uninstall: the kill-switched plane goes whole too.
	table.routes[learned] = true
	ran = ""
	held, err = removeRouting(withoutKillSwitchOffHold(context.Background()), ops, killSwitched)
	if err != nil || held || ran != "plain" || len(table.routes) != 0 {
		t.Fatalf("uninstall: held=%v ran=%q routes=%v err=%v", held, ran, table.routes, err)
	}
}

// OpenWrt: the guard is not dropped; it is replaced in one load by its off form, which holds the
// kill-switched list and releases an ordinary block list, and its boot copy says the same. Without a
// kill switch the guard goes, the block list's with it.
func TestOpenWrtRoutingOffKeepsTheGuard(t *testing.T) {
	s, _, _ := fastSyncServer(t)
	bootGuardPaths(t)
	runner := &exactKernelRecordRunner{}
	old := kernelTeardownRunner
	kernelTeardownRunner = func(executionKernelArtifactV1) exactKernelRunner { return runner }
	t.Cleanup(func() { kernelTeardownRunner = old })
	const blocked = "192.0.2.0/24"
	rev := func(killSwitch bool) *appliedRevision {
		profile := refrouterProfile()
		profile.Groups[0].KillSwitch = killSwitch
		profile.RoutingLists = append(profile.RoutingLists, model.RoutingList{ID: "ads", Name: "Ads", Outbound: model.OutboundBlock, Enabled: true, Manual: []string{blocked}})
		plan, _, err := pbr.Compile(&profile, pbr.Options{ListEgresses: true})
		if err != nil {
			t.Fatal(err)
		}
		art := exactKernelTestArtifact()
		art.Plan = plan
		r := &appliedRevision{Rev: "r1"}
		r.Materialization.SchemaVersion = ExecutionSnapshotSchemaV1
		r.Materialization.Kernel = art
		return r
	}
	ops := applyExecOps{
		core:              func(context.Context, executionCoreArtifactV1) error { return nil },
		kernelTeardown:    s.kernelTeardown,
		killSwitchOffHold: s.killSwitchOffHoldFor,
	}
	dropGuard := "nft delete table inet " + pbr.GuardTable

	killSwitched := rev(true)
	if guard := killSwitched.Materialization.Kernel.Plan.RenderNftGuard(); !strings.Contains(guard, blocked) || !strings.Contains(guard, "149.154.160.0/20") {
		t.Fatalf("setup: the running guard holds both lists:\n%s", guard)
	}
	held, err := removeRouting(context.Background(), ops, killSwitched)
	if err != nil || !held {
		t.Fatalf("held=%v err=%v", held, err)
	}
	if slices.Contains(runner.calls, dropGuard) {
		t.Fatalf("the guard was dropped: %q", runner.calls)
	}
	loaded := ""
	for i, call := range runner.calls {
		if call == "nft -f -" && strings.HasPrefix(runner.stdin[i], "table inet "+pbr.GuardTable+" {}") {
			loaded = runner.stdin[i]
		}
	}
	if !strings.Contains(loaded, "149.154.160.0/20") || strings.Contains(loaded, blocked) {
		t.Fatalf("the off guard must hold the kill-switched list only:\n%s", loaded)
	}
	boot, err := os.ReadFile(ksBootGuardFile)
	if err != nil || !strings.Contains(string(boot), "149.154.160.0/20") || strings.Contains(string(boot), blocked) {
		t.Fatalf("the boot copy is not the off guard (%v):\n%s", err, boot)
	}

	// A Test undone with nothing to go back to: the kill switch that a lost record left closed stays closed,
	// and a router nothing ran on is left as it was.
	for _, lost := range []bool{true, false} {
		runner.calls, runner.stdin = nil, nil
		s.applyState.mu.Lock()
		s.applyState.rec, s.applyState.loaded = applyStateRecord{RecordLost: lost}, true
		s.applyState.mu.Unlock()
		full := killSwitched.Materialization.Kernel.Plan.RenderNftGuard()
		if err := os.WriteFile(ksBootGuardFile, []byte(full), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.rollbackTo(context.Background(), ops, nil, &killSwitched.Materialization); err != nil {
			t.Fatal(err)
		}
		boot, _ := os.ReadFile(ksBootGuardFile)
		if held := !slices.Contains(runner.calls, dropGuard); held != lost || strings.Contains(string(boot), "149.154.160.0/20") != lost || strings.Contains(string(boot), blocked) {
			t.Fatalf("record lost %v: guard held %v, boot copy %q", lost, held, boot)
		}
	}

	// No kill switch (an ordinary block list only): the guard and its boot copy go.
	runner.calls, runner.stdin = nil, nil
	held, err = removeRouting(context.Background(), ops, rev(false))
	if err != nil || held || !slices.Contains(runner.calls, dropGuard) {
		t.Fatalf("held=%v calls=%q err=%v", held, runner.calls, err)
	}
	if _, err := os.Stat(ksBootGuardFile); !os.IsNotExist(err) {
		t.Fatalf("the boot copy was left: %v", err)
	}
}
