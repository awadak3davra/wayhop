package server

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"wayhop/internal/fakeip"
	"wayhop/internal/pbr"
)

func newD13Runtime(t *testing.T, ops fakeIPKernelOps) *fakeIPRuntime {
	t.Helper()
	oldState, oldSnapshot := fakeIPState, fakeIPSnapshot
	dir := t.TempDir()
	fakeIPState, fakeIPSnapshot = dir+"/fakeip", dir+"/fakeip.map"
	t.Cleanup(func() { fakeIPState, fakeIPSnapshot = oldState, oldSnapshot })

	r := &fakeIPRuntime{
		zones: map[string]fakeIPZone{
			"list_a": {name: "list_a", set4: "wd_list_a_4", mark: "0x00020000", mask: "0x00ff0000"},
			"list_b": {name: "list_b", set4: "wd_list_b_4", mark: "0x00030000", mask: "0x00ff0000"},
		},
		realAt: map[string]time.Time{},
		rules:  map[netip.Addr]fakeIPRule{},
		ops:    ops,
	}
	pool, err := fakeip.New(fakeip.Config{
		Prefix:  netip.MustParsePrefix(pbr.FakeIPPrefix),
		Max:     16,
		OnEvict: r.evictLater,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.pool = pool
	return r
}

func seedD13Mapping(t *testing.T, r *fakeIPRuntime, name, group string) fakeip.Entry {
	t.Helper()
	e, created, _ := r.pool.Assign(name, group)
	if !created {
		t.Fatalf("seed Assign(%q) was not created", name)
	}
	e, _ = r.pool.SetReal(name, []netip.Addr{netip.MustParseAddr(testRealAddr)})
	r.realAt[name] = time.Now()
	r.rules[e.Fake] = r.zones[group].rule(e.Real[0])
	return e
}

func TestKIMID13ListTogglePurgesMappings(t *testing.T) {
	ops := &recordingFakeIPOps{}
	r := newD13Runtime(t, ops)
	a := seedD13Mapping(t, r, "a.example", "list_a")
	seedD13Mapping(t, r, "b.example", "list_b")
	if err := r.syncLocked(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Another list remains FakeIP, so this is a per-list transition, not global teardown.
	zoneA := r.zones["list_a"]
	delete(r.zones, "list_a")
	if err := r.syncLocked(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.pool.ByName(a.Name); ok {
		t.Errorf("disabled list mapping remains in the pool: %+v", a)
	}
	if !strings.Contains(ops.all(), "ipset -exist del "+zoneA.set4+" "+a.Fake.String()) {
		t.Errorf("resync leaves the disabled list's fake in its still-live set:\n%s", ops.all())
	}

	r.zones["list_a"] = zoneA
	if err := r.syncLocked(context.Background()); err != nil {
		t.Fatal(err)
	}
	nat, err := os.ReadFile(pbr.FakeIPNatFile(fakeIPState))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(nat), dnatSpec(a.Fake, zoneA.rule(a.Real[0]))) {
		t.Errorf("re-enabling revives the stale mapping without a fresh resolution:\n%s", nat)
	}
}

// d13ReplayOps models the real restore semantics: replay replaces the declared chain's rules.
type d13ReplayOps struct {
	natPath string
	chain   []string
	replay  bool
}

func (o *d13ReplayOps) program(_ context.Context, body string) error {
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "iptables -t nat -A "+pbr.FakeIPChain+" ") {
			o.chain = append(o.chain, strings.TrimPrefix(line, "iptables -t nat -A "))
		}
	}
	if !o.replay {
		return nil
	}
	data, err := os.ReadFile(o.natPath)
	if err != nil {
		return err
	}
	o.chain = nil
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "-A "+pbr.FakeIPChain+" ") {
			o.chain = append(o.chain, strings.TrimPrefix(line, "-A "))
		}
	}
	return nil
}

func TestKIMID13HookReplayCannotErasePublishedAnswer(t *testing.T) {
	ops := &d13ReplayOps{}
	r := newD13Runtime(t, ops)
	old := seedD13Mapping(t, r, "old.example", "list_a")
	r.writeStateLocked()
	ops.natPath = pbr.FakeIPNatFile(fakeIPState)
	ops.chain = []string{dnatSpec(old.Fake, r.rules[old.Fake])}

	e, _, _ := r.pool.Assign("new.example", "list_a")
	e, _ = r.pool.SetReal(e.Name, []netip.Addr{netip.MustParseAddr(testRealAddr)})
	ops.replay = true // NDM rebuild lands after the add, while installLocked still has the old data file.
	if err := r.installLocked(context.Background(), r.zones["list_a"], e); err != nil {
		t.Fatal(err)
	}
	want := dnatSpec(e.Fake, r.zones["list_a"].rule(e.Real[0]))
	published, err := os.ReadFile(ops.natPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(published), want) {
		t.Fatalf("the mapping was not published after installation:\n%s", published)
	}
	if !strings.Contains(strings.Join(ops.chain, "\n"), want) {
		t.Fatalf("hook replay erased the mapping that installLocked now considers live:\n%s", ops.chain)
	}
}

func TestKIMID13RollbackKicksRuntime(t *testing.T) {
	s := &Server{applyStateDir: t.TempDir()}
	kick := s.fakeIP.kickChan()
	s.recordRollback()
	select {
	case <-kick:
	default:
		t.Fatal("rollback changed the applied plane without asking FakeIP to reconcile")
	}
}
