package server

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/rtblackhole"
)

// stubOffKeepLookup answers the names in answers and fails every other.
func stubOffKeepLookup(t *testing.T, answers map[string][]string) *[]string {
	t.Helper()
	var asked []string
	var mu sync.Mutex
	old := offKeepLookup
	offKeepLookup = func(_ context.Context, name string) ([]netip.Addr, error) {
		mu.Lock()
		asked = append(asked, name)
		slices.Sort(asked)
		mu.Unlock()
		var out []netip.Addr
		for _, a := range answers[name] {
			out = append(out, netip.MustParseAddr(a))
		}
		if len(out) == 0 {
			return nil, errors.New("no such host")
		}
		return out, nil
	}
	t.Cleanup(func() { offKeepLookup = old })
	return &asked
}

// setRoutingOff records routing switched off with the hold standing for rev.
func setRoutingOff(s *Server, rev *appliedRevision) {
	s.applyState.mu.Lock()
	st := s.stateLocked()
	st.Committed = rev
	st.RoutingOff = &routingOffRecord{At: 1, By: "test", KillSwitchHeld: true}
	s.applyState.mu.Unlock()
}

// keeneticOffServer is a KeeneticOS server whose kill-switched plane (ksPlan) is the revision the
// hold stands for, with the backstop's table and rules and the learned file stood in for.
func keeneticOffServer(t *testing.T) (*Server, *appliedRevision, *fakeRouteTable, applyExecOps) {
	t.Helper()
	s, _, _ := fastSyncServer(t)
	s.ksb.ready = filepath.Join(t.TempDir(), "ready")
	s.ksl.path = filepath.Join(t.TempDir(), "wayhop-learned.ipset")
	table := &fakeRouteTable{routes: map[netip.Prefix]bool{}}
	s.ksb.open = func(int) (rtblackhole.Table, error) { return table, nil }
	s.ksb.runRules = func(context.Context, executionKernelIpsetArtifactV1, string) error { return nil }
	s.ksb.readRules = func(context.Context, executionKernelIpsetArtifactV1) (string, error) { return "", nil }
	s.ksb.probeIfaces = func() []string { return []string{"br0"} }
	s.ksb.hookPath = filepath.Join(t.TempDir(), "netfilter.d", "50-wayhop-policy.sh")
	if err := os.MkdirAll(filepath.Dir(s.ksb.hookPath), 0o755); err != nil {
		t.Fatal(err)
	}
	oldHold := keeneticTeardownHoldRun
	keeneticTeardownHoldRun = func(context.Context, *exactKeeneticKernelAdapter, executionKernelIpsetArtifactV1, *pbr.Plan) error {
		return nil
	}
	t.Cleanup(func() { keeneticTeardownHoldRun = oldHold })
	plan := ksPlan(t, nil)
	io := keeneticPBROptions("eth3")
	io.LANIfaces, io.KillSwitchDNS = []string{"br0"}, "127.0.0.1#5353"
	art, err := buildKeeneticKernelIpsetArtifact(plan, exactKernelOptions(), io, keeneticPBRTestTools())
	if err != nil {
		t.Fatal(err)
	}
	rev := &appliedRevision{Rev: "r1"}
	rev.Materialization.SchemaVersion = ExecutionSnapshotSchemaV1
	rev.Materialization.Kernel = executionKernelArtifactV1{Action: ExecutionEnsurePresent, Ipset: art, Plan: plan}
	ops := applyExecOps{
		core:              func(context.Context, executionCoreArtifactV1) error { return nil },
		kernelTeardown:    s.kernelTeardown,
		resolverReload:    func(context.Context, executionKernelArtifactV1) error { return nil },
		killSwitchOffHold: s.killSwitchOffHoldFor,
	}
	return s, rev, table, ops
}

// KeeneticOS: what the resolver had put into the kill-switched sets when routing went off is written
// to the learned file before the sets go, the holding teardown keeps the file, and the hold puts its
// addresses back into the table after a reboot, when the sets are long gone.
func TestKeeneticRoutingOffHoldsLearnedAddressesAfterAReboot(t *testing.T) {
	s, rev, table, ops := keeneticOffServer(t)
	learned := netip.MustParsePrefix("198.51.100.7/32")
	bs := rev.Materialization.Kernel.Plan.KillSwitchBackstop(keeneticKillSwitchOptions(*rev.Materialization.Kernel.Ipset))
	if len(bs.Sets4) == 0 {
		t.Fatal("setup: the plan has no kill-switched domain set")
	}
	setsLive := true
	s.ksb.reader = func(executionKernelIpsetArtifactV1) ksMembers {
		return func(_ context.Context, set string) ([]netip.Prefix, error) {
			if !setsLive {
				return nil, errors.New("The set with the given name does not exist")
			}
			if set == bs.Sets4[0] {
				return []netip.Prefix{learned}, nil
			}
			return nil, nil
		}
	}
	held, err := removeRouting(context.Background(), ops, rev)
	if err != nil || !held {
		t.Fatalf("held=%v err=%v", held, err)
	}
	data, err := os.ReadFile(s.ksl.path)
	if err != nil || !strings.Contains(string(data), "198.51.100.7") {
		t.Fatalf("the learned file was not written before the sets went (%v):\n%s", err, data)
	}

	// A reboot: the table and the sets are empty, and boot re-asserts the off state.
	setsLive = false
	table.routes = map[netip.Prefix]bool{}
	s.ksb.installed = nil
	held, err = removeRouting(context.Background(), ops, rev)
	if err != nil || !held {
		t.Fatalf("after the reboot: held=%v err=%v", held, err)
	}
	if !table.routes[learned] || !table.routes[netip.MustParsePrefix("149.154.160.0/20")] {
		t.Fatalf("after the reboot the hold must put the learned address back: %v", table.routes)
	}
	if after, err := os.ReadFile(s.ksl.path); err != nil || string(after) != string(data) {
		t.Fatalf("the file was not kept as it was (%v):\n%s", err, after)
	}
	if s.learnedWriter().Pending() {
		t.Fatal("the teardown after the reboot left a write pending against sets that are gone")
	}

	// Switching on without a KeeneticOS plane takes the file away with the hold.
	s.releaseKillSwitchOffHold(context.Background(), &routingOffRecord{KillSwitchHeld: true, Leftover: rev}, nil)
	if _, err := os.Stat(s.ksl.path); !os.IsNotExist(err) {
		t.Fatalf("the learned file outlived the hold: %v", err)
	}
}

// KeeneticOS: while routing is off, the kill-switched names are asked of the router's own resolver,
// each as itself and as "www." of it, and the answers are added to the backstop's table. A pass while
// routing is on, or without a kill switch held, asks nothing.
func TestKeeneticRoutingOffAddsNamesResolvedAfterwards(t *testing.T) {
	s, rev, table, _ := keeneticOffServer(t)
	asked := stubOffKeepLookup(t, map[string][]string{"t.me": {"203.0.113.9"}, "www.t.me": {"2001:db8::9"}})

	s.offKeepOnce(context.Background())
	if len(*asked) != 0 {
		t.Fatalf("routing is on: nothing may be asked, asked %q", *asked)
	}

	setRoutingOff(s, rev)
	s.offKeepOnce(context.Background())
	if strings.Join(*asked, ",") != "t.me,www.t.me" {
		t.Fatalf("asked %q", *asked)
	}
	for _, p := range []string{"203.0.113.9/32", "2001:db8::9/128"} {
		if !table.routes[netip.MustParsePrefix(p)] {
			t.Fatalf("%s is not held: %v", p, table.routes)
		}
	}

	// Never taken away: an answer that changed adds, the old one stays.
	*asked = nil
	stubOffKeepLookup(t, map[string][]string{"t.me": {"203.0.113.10"}})
	s.offKeepOnce(context.Background())
	if !table.routes[netip.MustParsePrefix("203.0.113.9/32")] || !table.routes[netip.MustParsePrefix("203.0.113.10/32")] {
		t.Fatalf("routes %v", table.routes)
	}

	// Not held (an older record): nothing is asked.
	s.applyState.mu.Lock()
	s.stateLocked().RoutingOff.KillSwitchHeld = false
	s.applyState.mu.Unlock()
	asked = stubOffKeepLookup(t, nil)
	s.offKeepOnce(context.Background())
	if len(*asked) != 0 {
		t.Fatalf("no hold: asked %q", *asked)
	}
}

// KeeneticOS: the answers added while routing is off go into the learned file too (a reboot puts
// them back), the table never grows past its cap however many passes add to it, and switching on
// drops a write still pending, which would put the file back.
func TestKeeneticRoutingOffFilesAnswersWithinTheCap(t *testing.T) {
	s, rev, table, _ := keeneticOffServer(t)
	k := rev.Materialization.Kernel
	static := k.Plan.KillSwitchBackstop(keeneticKillSwitchOptions(*k.Ipset)).Routes()
	s.cfg.KillSwitchBackstopMax = static + 2
	setRoutingOff(s, rev)

	stubOffKeepLookup(t, map[string][]string{"t.me": {"203.0.113.9"}, "www.t.me": {"2001:db8::9"}})
	s.offKeepOnce(context.Background())
	if err := s.learnedWriter().Flush(); err != nil {
		t.Fatal(err)
	}
	got := map[netip.Prefix]bool{}
	for _, e := range s.learnedFileNow() {
		got[e.p] = true
	}
	if !got[netip.MustParsePrefix("203.0.113.9/32")] || !got[netip.MustParsePrefix("2001:db8::9/128")] {
		t.Fatalf("the answers were not filed: %v", got)
	}

	// Full: a later answer is not added, whatever this pass alone would count.
	stubOffKeepLookup(t, map[string][]string{"t.me": {"203.0.113.10"}})
	s.offKeepOnce(context.Background())
	if len(table.routes) != static+2 || table.routes[netip.MustParsePrefix("203.0.113.10/32")] {
		t.Fatalf("the cap of %d was passed: %v", static+2, table.routes)
	}

	// Room again (a raised cap): the answer is added and its write is pending when routing goes on.
	s.cfg.KillSwitchBackstopMax = static + 3
	s.offKeepOnce(context.Background())
	if !table.routes[netip.MustParsePrefix("203.0.113.10/32")] || !s.learnedWriter().Pending() {
		t.Fatalf("routes %v, pending %v", table.routes, s.learnedWriter().Pending())
	}
	// Switched on to a configuration without a KeeneticOS plane.
	s.applyState.mu.Lock()
	s.stateLocked().Committed = nil
	s.applyState.mu.Unlock()
	s.releaseKillSwitchOffHold(context.Background(), &routingOffRecord{KillSwitchHeld: true, Leftover: rev}, nil)
	if err := s.learnedWriter().Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.ksl.path); !os.IsNotExist(err) {
		t.Fatalf("a pending write put the learned file back after the hold went: %v", err)
	}
}

// OpenWrt: while routing is off, the names of the kill-switched list are asked and their answers put
// into the off guard's name set, and an address learned before is renewed before its timeout would
// release it.
func TestOpenWrtRoutingOffRenewsAndAddsNames(t *testing.T) {
	namesPaths(t)
	s, plan := openwrtServer(t, namedProfile(), &fakeTables{})
	s.cfg.RoutingMode = "hybrid"
	if len(plan.GuardNameSets) != 1 || plan.GuardNameSets[0].Set != "kn_tg_calls" {
		t.Fatalf("setup: name sets %+v", plan.GuardNameSets)
	}
	now := time.Unix(1_800_000_000, 0)
	s.ksn.now = func() time.Time { return now }
	s.ksn.write = func(string, []byte, os.FileMode) error { return nil }
	var programs []string
	oldRun := ksLearnRun
	ksLearnRun = func(*ksLearnTarget) func(context.Context, string) error {
		return func(_ context.Context, program string) error {
			programs = append(programs, program)
			return nil
		}
	}
	t.Cleanup(func() { ksLearnRun = oldRun })
	rev := s.committedRevision()
	if rev == nil || rev.Desired == nil {
		t.Fatal("setup: no committed revision with its profile")
	}
	// Learned while routing was on: an hour left of its timeout.
	old := netip.MustParseAddr("198.51.100.20")
	s.ksn.mu.Lock()
	s.ksn.loadLocked()
	s.ksn.sets["kn_tg_calls"] = map[netip.Addr]int64{old: now.Unix() + 3600}
	s.ksn.mu.Unlock()

	asked := stubOffKeepLookup(t, map[string][]string{"telegram.org": {"203.0.113.30"}})
	setRoutingOff(s, rev)
	s.offKeepOnce(context.Background())
	if !strings.Contains(strings.Join(*asked, ","), "telegram.org") {
		t.Fatalf("the list's name was not asked: %q", *asked)
	}
	all := strings.Join(programs, "")
	for _, want := range []string{
		"add element inet " + pbr.GuardTable + " kn_tg_calls_4 { 203.0.113.30 timeout 86400s }",
		"add element inet " + pbr.GuardTable + " kn_tg_calls_4 { 198.51.100.20 timeout 86400s }",
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in:\n%s", want, all)
		}
	}
	s.ksn.mu.Lock()
	exp := s.ksn.sets["kn_tg_calls"][old]
	s.ksn.mu.Unlock()
	if exp != now.Unix()+ksNameTTL {
		t.Fatalf("the learned address was not renewed: expires %d", exp)
	}

	// The next pass a minute later renews nothing that is fresh.
	programs = nil
	now = now.Add(time.Minute)
	stubOffKeepLookup(t, map[string][]string{"telegram.org": {"203.0.113.30"}})
	s.offKeepOnce(context.Background())
	if strings.Join(programs, "") != "" {
		t.Fatalf("a fresh hold was rewritten:\n%s", strings.Join(programs, ""))
	}
}

func TestOffKeepQueriesAndBatches(t *testing.T) {
	for _, tc := range []struct {
		in string
		ok bool
	}{{"t.me", true}, {"cdn-1.example.com", true}, {"regexp:.*", false}, {"intranet", false}, {"a b.com", false}} {
		if offKeepAskable(tc.in) != tc.ok {
			t.Errorf("offKeepAskable(%q) = %v", tc.in, !tc.ok)
		}
	}
	p := &model.Profile{
		Endpoints:    []model.Endpoint{{ID: "nl", Engine: model.EngineExternal, Enabled: true, Server: "203.0.113.1", Params: map[string]any{"interface": "nwg1"}}},
		Groups:       []model.Group{{ID: "grp", Type: model.GroupURLTest, Members: []string{"nl"}, KillSwitch: true}},
		RoutingLists: []model.RoutingList{{ID: "dom", Enabled: true, Outbound: "grp"}},
	}
	for i := 0; i < 50; i++ {
		p.RoutingLists[0].Manual = append(p.RoutingLists[0].Manual, "n"+string(rune('a'+i%26))+string(rune('a'+i/26))+".example")
	}
	pl, _, err := pbr.Compile(p, pbr.Options{CollectDomainZones: true, ListEgresses: true})
	if err != nil {
		t.Fatal(err)
	}
	io := keeneticPBROptions("eth3")
	io.LANIfaces, io.KillSwitchDNS = []string{"br0"}, "127.0.0.1#5353"
	art, err := buildKeeneticKernelIpsetArtifact(pl, exactKernelOptions(), io, keeneticPBRTestTools())
	if err != nil {
		t.Fatal(err)
	}
	rev := &appliedRevision{Rev: "r9"}
	k := executionKernelArtifactV1{Action: ExecutionEnsurePresent, Ipset: art, Plan: pl}
	qs := offKeepQueriesOf(rev, k)
	if len(qs) != 100 || qs[0].set4 == "" || qs[0].set6 == "" || qs[1].name != "www."+qs[0].name {
		t.Fatalf("queries %d: %+v", len(qs), qs[:2])
	}
	s := &Server{}
	seen := map[string]int{}
	for i := 0; i < 3; i++ {
		b := s.offKeepBatch(rev, k)
		if len(b) != offKeepQueries {
			t.Fatalf("batch %d has %d", i, len(b))
		}
		for _, q := range b {
			seen[q.name]++
		}
	}
	// 192 asks over 100 names: every name at least once, none more than twice.
	if len(seen) != 100 {
		t.Fatalf("the walk skipped names: %d of 100", len(seen))
	}
	for name, n := range seen {
		if n > 2 {
			t.Fatalf("%s asked %d times", name, n)
		}
	}
}
