package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// namesOffServer is a router in fast mode with an applied list of names and one of addresses, whose
// kernel plane stands.
func namesOffServer(t *testing.T) *Server {
	t.Helper()
	s := gateSeed(t)
	cfg := s.config()
	cfg.Demo, cfg.RoutingMode = false, "fast"
	s.cfg = &cfg
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	return s
}

func namesOffPlan() *pbr.Plan {
	return &pbr.Plan{FastDNS: true, Zones: []pbr.Zone{
		{Name: pbr.ListZoneName("sites"), Domains: []string{"site.example"}},
		{Name: pbr.ListZoneName("nets"), V4: []string{"198.51.100.0/24"}},
		{Name: pbr.ListZoneNames("tv")[1], RemoteList: "tv"},
	}}
}

// A dnsmasq that takes no names leaves the plane standing and every site of the lists on the common
// way. The panel used to call that verified.
func TestListsWhoseNamesTheResolverDoesNotTakeAreSaidToGoPastTheirExit(t *testing.T) {
	zones := namesOffPlan().NameZones()
	for id, want := range map[string]string{"sites": saidNoNftset, "tv": saidNoNftset, "nets": "", "gone": ""} {
		if got := listNamesOff(saidNoNftset, zones, id); got != want {
			t.Errorf("list %q: %q, want %q", id, got, want)
		}
	}
	if got := listNamesOff("", zones, "sites"); got != "" {
		t.Errorf("names in force, and the list says %q", got)
	}
	if (*pbr.Plan)(nil).NameZones() == nil {
		t.Error("no plan is no zones, not a crash")
	}
}

func TestTheStateAndTheListsSayTheNamesAreOff(t *testing.T) {
	s := namesOffServer(t)
	prof := s.store.Profile()
	prof.RoutingLists = []model.RoutingList{
		{ID: "sites", Name: "Sites", Enabled: true, Outbound: "direct", Manual: []string{"site.example"}},
		{ID: "nets", Name: "Nets", Enabled: true, Outbound: "direct", Manual: []string{"198.51.100.0/24"}},
	}
	if err := s.store.Restore(prof); err != nil {
		t.Fatal(err)
	}
	s.applyState.rec = applyStateRecord{Committed: &appliedRevision{Rev: "r1", At: 1,
		Materialization: executionMaterializationV1{SchemaVersion: ExecutionSnapshotSchemaV1,
			Kernel: executionKernelArtifactV1{Action: ExecutionEnsurePresent, Plan: namesOffPlan(), Renderer: kernelRendererID()}}}}
	s.applyState.loaded = true
	s.markKernelPlane(kernelPlanePresent)

	read := func() (state map[string]any, lists map[string]map[string]any) {
		w := httptest.NewRecorder()
		s.handleState(w, httptest.NewRequest("GET", "/api/state", nil))
		if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil {
			t.Fatal(err)
		}
		w = httptest.NewRecorder()
		s.handleRoutingStatus(w, httptest.NewRequest("GET", "/api/routing/status", nil))
		var rows []map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		lists = map[string]map[string]any{}
		for _, r := range rows {
			lists[r["id"].(string)] = r
		}
		return state, lists
	}
	set := func(err, snippet string, backedOut bool) {
		s.fastDNS.mu.Lock()
		s.fastDNS.err, s.fastDNS.snippet, s.fastDNS.backedOut = err, snippet, backedOut
		s.fastDNS.mu.Unlock()
	}

	for _, c := range []struct {
		name, err, snippet string
		backedOut          bool
		want               string
	}{
		{"in force", "", "nftset=…", false, ""},
		{"not filled yet", "", "", false, ""},
		{"a newer snippet failed, the last one works", "the snippet could not be written", "nftset=…", false, ""},
		{"plain dnsmasq", errNoNftset, "", false, saidNoNftset},
		{"another failure", "dnsmasq's conf-dir was not found", "", false, saidNamesOff},
		{"backed out", "the LAN's DNS failed", "", true, saidNamesOff},
	} {
		set(c.err, c.snippet, c.backedOut)
		state, lists := read()
		said, _ := state["names_off"].(string)
		if said != c.want {
			t.Errorf("%s: state says %q, want %q", c.name, said, c.want)
		}
		wantEffective := effectiveApplied
		if c.want != "" {
			wantEffective = effectiveDrift
		}
		if state["effective"] != wantEffective {
			t.Errorf("%s: effective = %v (%v), want %s", c.name, state["effective"], state["effective_reason"], wantEffective)
		}
		sites, nets := lists["sites"], lists["nets"]
		if e, _ := sites["error"].(string); e != c.want || sites["ok"] != (c.want == "") || (sites["past"] == true) != (c.want != "") {
			t.Errorf("%s: the list of names = %v", c.name, sites)
		}
		if nets["ok"] != true || nets["error"] != nil || nets["past"] != nil {
			t.Errorf("%s: the list of addresses = %v, want it untouched", c.name, nets)
		}
	}
}

// The answer about dnsmasq's build was kept ten minutes whatever happened to the program, so a
// dnsmasq-full just installed was refused by Review and missed by the attempts to restore.
func TestAnotherDnsmasqIsAskedAtOnceAndEndsTheWait(t *testing.T) {
	oldVersion, oldIdentity, oldLook := fastDNSVersion, dnsmasqIdentity, nftsetLook
	t.Cleanup(func() { fastDNSVersion, dnsmasqIdentity, nftsetLook = oldVersion, oldIdentity, oldLook })
	built, asked, program := "Compile time options: IPv6 no-nftset auth", 0, "plain"
	fastDNSVersion = func(context.Context) (string, error) { asked++; return built, nil }
	dnsmasqIdentity = func() string { return program }
	nftsetLook = 5 * time.Millisecond

	s := namesOffServer(t)
	ctx := context.Background()
	first, again := s.dnsmasqNftset(ctx), s.dnsmasqNftset(ctx)
	if first != -1 || again != -1 || asked != 1 {
		t.Fatalf("the plain one asked %d times", asked)
	}
	s.fastDNS.mu.Lock()
	s.fastDNS.err = errNoNftset
	s.fastDNS.mu.Unlock()

	start := time.Now()
	if !s.waitConverge(ctx, 60*time.Millisecond) || time.Since(start) < 50*time.Millisecond {
		t.Fatalf("with the plain one still there the wait ended after %s", time.Since(start))
	}
	built, program = "Compile time options: IPv6 nftset auth", "full"
	start = time.Now()
	if !s.waitConverge(ctx, time.Minute) || time.Since(start) > 20*time.Second {
		t.Fatalf("with dnsmasq-full there the wait went on for %s", time.Since(start))
	}
	// A failure of another kind is no reason to hurry.
	s.fastDNS.mu.Lock()
	s.fastDNS.err = "something else"
	s.fastDNS.mu.Unlock()
	start = time.Now()
	if !s.waitConverge(ctx, 60*time.Millisecond) || time.Since(start) < 50*time.Millisecond {
		t.Fatalf("another failure cut the wait to %s", time.Since(start))
	}
	stop, cancel := context.WithCancel(ctx)
	cancel()
	if s.waitConverge(stop, time.Minute) {
		t.Fatal("a stopped daemon goes on waiting")
	}
	if !strings.Contains(saidNoNftset, "dnsmasq-full") {
		t.Fatal("the sentence names no cure")
	}
}
