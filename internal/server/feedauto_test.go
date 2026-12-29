package server

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/changeset"
	"wayhop/internal/config"
	"wayhop/internal/failsafe"
	"wayhop/internal/health"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/platform"
	"wayhop/internal/store"
)

// Feed auto-apply (wave 9): the guards, the narrow swap, the connectivity check and its revert.

func feedCIDRs(from, n int) []string {
	out := make([]string, 0, n)
	for i := from; i < from+n; i++ {
		out = append(out, fmt.Sprintf("45.%d.%d.0/24", i/256, i%256))
	}
	return out
}

func feedProtect() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("192.168.50.0/24"), // the LAN
		netip.MustParsePrefix("192.168.50.1/32"), // the router
		netip.MustParsePrefix("100.64.0.1/32"),   // the WAN gateway
		netip.MustParsePrefix("203.0.113.9/32"),  // a configured VPS
	}
}

func TestFeedAutoHold_Rules(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	old := feedCIDRs(0, 1000)
	ok := func() feedCase {
		return feedCase{HasCIDR: true, OldCIDRs: old, NewCIDRs: append(append([]string{}, old...), feedCIDRs(5000, 10)...),
			Protect: feedProtect(), Now: now}
	}
	cases := []struct {
		name string
		mod  func(*feedCase)
		want string // substring of the hold; "" = may go in
	}{
		{"a small update goes in", func(*feedCase) {}, ""},
		{"Safe Test running", func(c *feedCase) { c.Busy = feedHoldTest }, "Safe Test"},
		{"Apply running", func(c *feedCase) { c.Busy = feedHoldApply }, "Apply is running"},
		{"empty list", func(c *feedCase) { c.NewCIDRs = nil }, "empty"},
		{"empty name feed", func(c *feedCase) { c.HasNames, c.OldNames, c.NewNames = true, []string{"a.example"}, nil }, "empty"},
		{"auto-applied 1 h ago", func(c *feedCase) { c.LastApplied = now.Add(-time.Hour) }, "6 hours"},
		{"auto-applied 7 h ago", func(c *feedCase) { c.LastApplied = now.Add(-7 * time.Hour) }, ""},
		// The size of a change holds nothing: only a failed download or an empty list does.
		{"a quarter and more goes in", func(c *feedCase) { c.NewCIDRs = append(append([]string{}, old...), feedCIDRs(5000, 900)...) }, ""},
		{"over 5000 lines goes in", func(c *feedCase) {
			big := feedCIDRs(0, 30000)
			c.OldCIDRs, c.NewCIDRs = big, append(append([]string{}, big...), feedCIDRs(40000, 5001)...)
		}, ""},
		{"a list replaced whole goes in", func(c *feedCase) { c.NewCIDRs = feedCIDRs(9000, 1200) }, ""},
		{"a list shrunk to one entry goes in", func(c *feedCase) { c.NewCIDRs = old[:1] }, ""},
		{"a first content goes in", func(c *feedCase) { c.OldCIDRs = nil }, ""},
		{"too broad /7", func(c *feedCase) { c.NewCIDRs = append(c.NewCIDRs, "10.0.0.0/7") }, "too broad"},
		{"/8 is not too broad", func(c *feedCase) { c.NewCIDRs = append(c.NewCIDRs, "10.0.0.0/8") }, ""},
		{"covers the LAN", func(c *feedCase) { c.NewCIDRs = append(c.NewCIDRs, "192.168.0.0/16") }, "covers your network"},
		{"inside the LAN", func(c *feedCase) { c.NewCIDRs = append(c.NewCIDRs, "192.168.50.128/25") }, "covers your network"},
		{"covers the gateway", func(c *feedCase) { c.NewCIDRs = append(c.NewCIDRs, "100.64.0.0/24") }, "covers your network"},
		{"covers a VPS", func(c *feedCase) { c.NewCIDRs = append(c.NewCIDRs, "203.0.113.0/24") }, "covers your network"},
		{"a bare VPS address", func(c *feedCase) { c.NewCIDRs = append(c.NewCIDRs, "203.0.113.9") }, "covers your network"},
		{"downloaded over WAN", func(c *feedCase) { c.ViaWAN = true }, "over your provider"},
		// An entry already in service was accepted before: it does not hold every later update.
		{"a VPS entry already in service", func(c *feedCase) {
			c.OldCIDRs = append(append([]string{}, old...), "203.0.113.0/24")
			c.NewCIDRs = append(append([]string{}, c.OldCIDRs...), feedCIDRs(5000, 10)...)
		}, ""},
		{"a broad entry already in service", func(c *feedCase) {
			c.OldCIDRs = append(append([]string{}, old...), "10.0.0.0/7")
			c.NewCIDRs = append(append([]string{}, c.OldCIDRs...), feedCIDRs(5000, 10)...)
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := ok()
			tc.mod(&c)
			got := feedAutoHold(c)
			if tc.want == "" && got != "" {
				t.Fatalf("held: %q", got)
			}
			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Fatalf("hold %q, want one saying %q", got, tc.want)
			}
		})
	}
}

func TestFeedOnlyProfile_TakesOnlyTheFeed(t *testing.T) {
	base := model.Profile{
		Endpoints: []model.Endpoint{{ID: "nl", Name: "NL", Enabled: true}},
		RoutingLists: []model.RoutingList{
			{ID: "af", Name: "Antifilter", Enabled: true, Outbound: "nl", CIDRSource: "https://feed.example/a.txt", CIDRCache: []string{"198.18.0.0/24"}, CIDRRefreshed: 1},
			{ID: "work", Name: "Work", Enabled: true, Outbound: "direct", Manual: []string{"work.example"}},
		},
	}
	desired := base
	desired.Endpoints = append(append([]model.Endpoint{}, base.Endpoints...), model.Endpoint{ID: "de", Name: "DE", Enabled: true})
	desired.RoutingLists = []model.RoutingList{base.RoutingLists[0], base.RoutingLists[1]}
	desired.RoutingLists[0].Name = "Antifilter (renamed, not applied)"
	desired.RoutingLists[0].Outbound = "de"
	desired.RoutingLists[0].CIDRCache = []string{"198.18.0.0/24", "198.18.1.0/24"}
	desired.RoutingLists[0].CIDRRefreshed = 99
	desired.RoutingLists[1].Outbound = "nl"

	got, hold := feedOnlyProfile(base, desired, []string{"af"})
	if hold != "" {
		t.Fatalf("held: %s", hold)
	}
	af := got.RoutingListByID("af")
	if len(af.CIDRCache) != 2 || af.CIDRRefreshed != 99 {
		t.Errorf("the feed was not taken: %+v", af)
	}
	if af.Name != "Antifilter" || af.Outbound != "nl" {
		t.Errorf("the list's own pending edits were swept in: name %q outbound %q", af.Name, af.Outbound)
	}
	if w := got.RoutingListByID("work"); w.Outbound != "direct" {
		t.Errorf("another list's pending edit was swept in: %q", w.Outbound)
	}
	if len(got.Endpoints) != 1 {
		t.Errorf("a pending endpoint was swept in: %d endpoints", len(got.Endpoints))
	}
	if len(base.RoutingLists[0].CIDRCache) != 1 {
		t.Error("the committed profile was modified in place")
	}

	desired.RoutingLists[0].CIDRSource = "https://other.example/b.txt"
	if _, hold := feedOnlyProfile(base, desired, []string{"af"}); hold != feedHoldEdited {
		t.Errorf("a re-sourced list: hold %q", hold)
	}
	if _, hold := feedOnlyProfile(base, desired, []string{"missing"}); hold == "" {
		t.Error("a deleted list was not held")
	}
}

func TestFeedOnlyDelta(t *testing.T) {
	prev := applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)
	clone := func() *executionMaterializationV1 { c := *prev; return &c }
	if why := feedOnlyDelta(prev, clone()); why != "" {
		t.Errorf("same planes: %q", why)
	}
	next := clone()
	next.Core.Config = []byte(`{"log":{"level":"debug"}}`)
	if why := feedOnlyDelta(prev, next); !strings.Contains(why, "core restart") {
		t.Errorf("core change: %q", why)
	}
	next = clone()
	next.PluginAction = ExecutionEnsurePresent
	next.Plugins = []executionPluginSpecV1{{ID: "awg1", Endpoint: executionAWGEndpoint("awg1")}}
	if why := feedOnlyDelta(prev, next); !strings.Contains(why, "tunnel restart") {
		t.Errorf("plugin change: %q", why)
	}
	next = applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, true)
	if why := feedOnlyDelta(prev, next); !strings.Contains(why, "router's own") {
		t.Errorf("native change: %q", why)
	}
	// A kernel plane that changes must be installed on both sides.
	coreOnly := applytest_materialization(ExecutionEnsurePresent, ExecutionEnsureAbsent, ExecutionEnsureAbsent, false)
	if why := feedOnlyDelta(coreOnly, prev); !strings.Contains(why, "kernel routing plane") {
		t.Errorf("a kernel plane appearing: %q", why)
	}
}

// On a Keenetic the running-config hash and the read-back priorities change with any NDM edit; a
// plan that installs the same objects must still count as unchanged (seen live 05.12: every feed
// update was held as "changes the router's own tunnels").
func TestNativeTargetDiff_IgnoresCaptureEvidence(t *testing.T) {
	plan := func(rev string, was map[string]int, routes ...string) *nativeplan.Plan {
		return &nativeplan.Plan{Platform: platform.Keenetic, Keenetic: &keenetic.Plan{
			Routes: routes, RunningConfigRev: rev, GlobalPriorityWas: was,
			GlobalPriority: map[string]int{"ISP": 100}, Warnings: []string{rev},
		}}
	}
	a := plan("aaaa", map[string]int{"ISP": 50}, "ip route 198.51.100.0/24 Wireguard0 auto")
	if d := nativeTargetDiff(a, plan("bbbb", map[string]int{"ISP": 70}, "ip route 198.51.100.0/24 Wireguard0 auto")); len(d) != 0 {
		t.Errorf("evidence-only change counted: %v", d)
	}
	d := nativeTargetDiff(a, plan("aaaa", nil, "ip route 198.51.100.0/24 Wireguard1 auto"))
	if !slices.Equal(d, []string{"Keenetic.Routes"}) {
		t.Errorf("a route change: %v", d)
	}
	if d := nativeTargetDiff(a, nil); len(d) == 0 {
		t.Error("a plan going away was not counted")
	}
	if d := nativeTargetDiff(nil, nil); len(d) != 0 {
		t.Errorf("no plan on either side: %v", d)
	}
}

// Without a kernel plane (OpenWrt in tun mode, Keenetic in compatibility mode without one) a feed that
// lives in the core's rule-set file goes in as a file write; the core's config must stay the same.
func TestFeedOnlyDelta_noKernel(t *testing.T) {
	coreOnly := applytest_materialization(ExecutionEnsurePresent, ExecutionEnsureAbsent, ExecutionEnsureAbsent, false)
	coreOnly.Core.RuleSets = []executionRuleSetFileV1{{Tag: "rsf-af", Path: "/tmp/wayhop/rulesets/rsf-af.json", Content: []byte(`{"version":3,"rules":[]}`)}}
	next := *coreOnly
	next.Core.RuleSets = []executionRuleSetFileV1{{Tag: "rsf-af", Path: "/tmp/wayhop/rulesets/rsf-af.json", Content: []byte(`{"version":3,"rules":[{"domain_suffix":["a.example"]}]}`)}}
	if why := feedOnlyDelta(coreOnly, &next); why != "" {
		t.Errorf("a file-only change on a core without a kernel plane: %q", why)
	}
	if !feedRuleSetsDiffer(coreOnly, &next) || feedKernelDiffers(coreOnly, &next) {
		t.Error("the change was not read as the rule-set file alone")
	}
	// Migration: a core applied by a build that kept the feed inline has no files; its config differs.
	old := applytest_materialization(ExecutionEnsurePresent, ExecutionEnsureAbsent, ExecutionEnsureAbsent, false)
	old.Core.Config = []byte(`{"route":{"rule_set":[{"tag":"rsm-af","type":"inline"}]}}`)
	if why := feedOnlyDelta(old, &next); why != feedHoldMigrate {
		t.Errorf("migration: %q", why)
	}
	// Without sing-box there is nothing to restart, whatever its config would say.
	noCore, noCoreNext := *coreOnly, *coreOnly
	noCore.Core.Action, noCoreNext.Core.Action = ExecutionEnsureAbsent, ExecutionEnsureAbsent
	noCoreNext.Core.Config = []byte(`{"log":{"level":"debug"}}`)
	if why := feedOnlyDelta(&noCore, &noCoreNext); why != "" {
		t.Errorf("a config nobody runs: %q", why)
	}
	// After that one Apply both sides carry files: a config change is the generic restart again.
	changed := next
	changed.Core.Config = []byte(`{"log":{"level":"debug"}}`)
	if why := feedOnlyDelta(coreOnly, &changed); !strings.Contains(why, "core restart") {
		t.Errorf("a config change with files on both sides: %q", why)
	}
}

// feedHarness is a non-demo Server with a committed revision carrying list "af" (1000 prefixes), fake
// adapters that record which kernel artifact went over which, and hooks for the clock and the probe.
type feedHarness struct {
	t     *testing.T
	s     *Server
	fake  *applytest_ops
	mu    sync.Mutex
	now   time.Time
	swaps []string // "new<-old": the target's and the previous artifact's Nft
	probe []failsafe.Health
	calls int // probes made
	kerr  error
}

func newFeedHarness(t *testing.T, auto *bool, source string) *feedHarness {
	t.Helper()
	s, fake := applytest_server(t)
	h := &feedHarness{t: t, s: s, fake: fake, now: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}
	ops := fake.ops()
	ops.kernel = func(_ context.Context, target executionKernelArtifactV1, previous *executionKernelArtifactV1) error {
		fake.record("kernel")
		h.mu.Lock()
		defer h.mu.Unlock()
		prev := "-"
		if previous != nil {
			prev = string(previous.Nft)
		}
		h.swaps = append(h.swaps, string(target.Nft)+"<-"+prev)
		err := h.kerr
		h.kerr = nil
		return err
	}
	ops.kernelTeardown = func(context.Context, executionKernelArtifactV1) error {
		t.Error("the kernel plane was torn down: a kill-switched list would leave by the provider")
		return nil
	}
	s.execOps = &ops
	s.monitor = health.NewMonitor(nil, s.store, nil, true)
	s.feedAuto.now = func() time.Time { h.mu.Lock(); defer h.mu.Unlock(); return h.now }
	s.feedAuto.sleep = func(context.Context, time.Duration) error { return nil }
	s.feedAuto.protect = func(context.Context, model.Profile) []netip.Prefix { return feedProtect() }
	s.feedAuto.probe = func(context.Context) failsafe.Health {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.calls++
		if len(h.probe) == 0 {
			return failsafe.HealthUp
		}
		r := h.probe[0]
		h.probe = h.probe[1:]
		return r
	}
	n := 0
	s.feedAuto.prepare = func(_ context.Context, ids []string) (*feedSwap, string, error) {
		base := s.committedRevision()
		prof, hold := feedOnlyProfile(base.Desired.Profile, s.store.Profile(), ids)
		if hold != "" {
			return nil, hold, nil
		}
		n++
		next := base.Materialization
		next.Kernel.Nft = []byte(fmt.Sprintf("new%d", n))
		return &feedSwap{prev: &base.Materialization, rev: &appliedRevision{Rev: fmt.Sprintf("rev-new%d", n), At: h.now.Unix(),
			Desired: &appliedDesired{Profile: prof, Config: base.Desired.Config}, Materialization: next}}, "", nil
	}
	if err := s.store.UpsertRoutingList(model.RoutingList{ID: "af", Name: "Antifilter", Enabled: true, Outbound: "direct",
		CIDRSource: source, CIDRCache: feedCIDRs(0, 1000), AutoApply: auto}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertRoutingList(model.RoutingList{ID: "work", Name: "Work", Enabled: true, Outbound: "direct",
		Manual: []string{"work.example"}}); err != nil {
		t.Fatal(err)
	}
	m := applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)
	m.Kernel.Nft = []byte("old")
	s.recordApplied(true, &appliedRevision{Rev: "rev-old", At: 1,
		Desired: &appliedDesired{Profile: s.store.Profile(), Config: s.config()}, Materialization: *m})
	fake.reset()
	return h
}

// download stands for the refresh loop writing a new feed into the saved profile.
func (h *feedHarness) download(cidrs []string) {
	h.t.Helper()
	rl := h.list("af")
	if _, err := h.s.store.SetRoutingListCaches(map[string]store.CacheUpdate{"af": {Source: rl.CIDRSource, CIDRs: cidrs}}); err != nil {
		h.t.Fatal(err)
	}
}

// list is a copy of the saved list id.
func (h *feedHarness) list(id string) *model.RoutingList {
	p := h.s.store.Profile()
	rl := p.RoutingListByID(id)
	if rl == nil {
		h.t.Fatalf("no list %q", id)
	}
	out := *rl
	return &out
}

func (h *feedHarness) committedCIDRs() int {
	c := h.s.committedRevision()
	return len(c.Desired.Profile.RoutingListByID("af").CIDRCache)
}

func (h *feedHarness) swapLog() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.swaps...)
}

func (h *feedHarness) lastEvent() health.Event {
	evs := h.s.monitor.Events(0)
	for _, e := range evs {
		if e.Kind == "list_update" {
			return e
		}
	}
	return health.Event{}
}

var plus10 = append(feedCIDRs(0, 1000), feedCIDRs(5000, 10)...)

func on() *bool { v := true; return &v }

// The update goes in as a kernel swap alone, and the user's pending edits stay pending.
func TestFeedAutoPass_AppliesOnlyTheFeed(t *testing.T) {
	h := newFeedHarness(t, on(), "https://feed.example/a.txt")
	// The user's own pending edits: another list's route and this list's name.
	w := *h.list("work")
	w.Outbound = "block"
	if err := h.s.store.UpsertRoutingList(w); err != nil {
		t.Fatal(err)
	}
	af := *h.list("af")
	af.Name = "Antifilter, renamed"
	af.CIDRCache = nil // the panel never sends the cache; the store keeps it
	if err := h.s.store.UpsertRoutingList(af); err != nil {
		t.Fatal(err)
	}
	h.download(plus10)

	h.s.feedAutoPass(context.Background())

	if got := h.swapLog(); len(got) != 1 || got[0] != "new1<-old" {
		t.Fatalf("swaps %v, want one new1<-old", got)
	}
	for _, c := range h.fake.snapshot() {
		if strings.HasPrefix(c, "core") || strings.HasPrefix(c, "plugins") || strings.Contains(c, "Native") {
			t.Errorf("a feed update touched another plane: %v", h.fake.snapshot())
		}
	}
	if h.committedCIDRs() != 1010 {
		t.Errorf("committed %d prefixes, want 1010", h.committedCIDRs())
	}
	committed := h.s.committedRevision().Desired.Profile
	if committed.RoutingListByID("af").Name != "Antifilter" || committed.RoutingListByID("work").Outbound != "direct" {
		t.Error("the user's pending edits were applied with the feed")
	}
	desired, _ := h.s.captureDesiredSnapshot()
	pc := h.s.planChanges(desired, h.s.committedRevision())
	if pc.FeedCount != 0 || pc.Count == 0 {
		t.Errorf("after the update: %d rows, %d of them feed rows; want the user's edits only", pc.Count, pc.FeedCount)
	}
	if st := h.s.feedState("af"); st.Outcome != feedOutcomeApplied || st.Added != 10 || st.Removed != 0 {
		t.Errorf("state %+v", st)
	}
	if e := h.lastEvent(); e.From != feedOutcomeApplied || e.To != "+10 -0" || e.Name != "Antifilter, renamed" {
		t.Errorf("event %+v", e)
	}
	if h.s.applyStateRecordInFlight() {
		t.Error("the in-flight mark stayed")
	}
}

// A manual refresh ("Refresh sources", the bot's command) of a list that applies its updates by
// itself puts the update in right away, not at the refresh loop's next tick an hour later, and the
// answer tells the panel nobody needs to press Apply. A list that waits for review says so.
func TestManualRefreshAppliesAnAutoListAtOnce(t *testing.T) {
	for _, tc := range []struct {
		name  string
		auto  *bool
		swaps int
		waits bool
	}{{"applies by itself", on(), 1, false}, {"waits for review", nil, 0, true}} {
		t.Run(tc.name, func(t *testing.T) {
			feed := feedServer(t, strings.Join(plus10, "\n")+"\n")
			h := newFeedHarness(t, tc.auto, feed.URL)
			h.s.allowInternalFetch = true
			rec := httptest.NewRecorder()
			h.s.handleRoutingRefresh(rec, httptest.NewRequest("POST", "/api/routing/refresh", strings.NewReader(`{"id":"af"}`)))
			h.s.stopBackground() // joins the pass the refresh started
			var resp struct {
				Changed bool `json:"changed"`
				Waits   bool `json:"waits"`
			}
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &resp) != nil || !resp.Changed {
				t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
			}
			if resp.Waits != tc.waits {
				t.Errorf("waits = %v, want %v", resp.Waits, tc.waits)
			}
			if got := h.swapLog(); len(got) != tc.swaps {
				t.Fatalf("swaps %v, want %d", got, tc.swaps)
			}
			if tc.swaps == 1 && h.committedCIDRs() != 1010 {
				t.Errorf("committed %d prefixes, want 1010", h.committedCIDRs())
			}
		})
	}
}

func (s *Server) applyStateRecordInFlight() bool {
	rec, _ := s.applyStateSnapshot()
	return rec.InFlight != nil
}

// Two failed probes in a row put the previous set back, over the new one, and the update stays
// pending with the reason. It is not tried again for the same content.
func TestFeedAutoPass_RevertsOnLostConnectivity(t *testing.T) {
	h := newFeedHarness(t, on(), "https://feed.example/a.txt")
	h.download(plus10)
	h.probe = []failsafe.Health{failsafe.HealthUp, failsafe.HealthDown, failsafe.HealthDown}

	h.s.feedAutoPass(context.Background())

	if got := h.swapLog(); len(got) != 2 || got[0] != "new1<-old" || got[1] != "old<-new1" {
		t.Fatalf("swaps %v, want the new set in and then the old one back over it", got)
	}
	if h.s.committedRevision().Rev != "rev-old" {
		t.Error("a reverted update was committed")
	}
	st := h.s.feedState("af")
	if st.Outcome != feedOutcomeReverted || st.Reason != feedHoldRevertedBy {
		t.Errorf("state %+v", st)
	}
	if e := h.lastEvent(); e.From != feedOutcomeReverted || e.Detail != feedHoldRevertedBy {
		t.Errorf("event %+v", e)
	}
	desired, _ := h.s.captureDesiredSnapshot()
	if pc := h.s.planChanges(desired, h.s.committedRevision()); pc.FeedCount != 1 {
		t.Errorf("the reverted update is not pending: %d feed rows", pc.FeedCount)
	}
	if h.s.applyStateRecordInFlight() {
		t.Error("the in-flight mark stayed")
	}
	h.s.feedAutoPass(context.Background())
	if len(h.swapLog()) != 2 {
		t.Error("the same reverted content was tried again")
	}
	// New content from the next download is decided afresh.
	h.download(append(append([]string{}, plus10...), feedCIDRs(6000, 3)...))
	h.s.feedAutoPass(context.Background())
	if len(h.swapLog()) != 3 || h.committedCIDRs() != 1013 {
		t.Errorf("the next download was not applied: swaps %v, committed %d", h.swapLog(), h.committedCIDRs())
	}
}

// One failed probe among good ones is not a loss.
func TestFeedAutoPass_OneFailedProbeIsNotALoss(t *testing.T) {
	h := newFeedHarness(t, on(), "https://feed.example/a.txt")
	h.download(plus10)
	h.probe = []failsafe.Health{failsafe.HealthUp, failsafe.HealthDown, failsafe.HealthUp, failsafe.HealthDown, failsafe.HealthUnknown}
	h.s.feedAutoPass(context.Background())
	if h.committedCIDRs() != 1010 || len(h.swapLog()) != 1 {
		t.Errorf("committed %d, swaps %v", h.committedCIDRs(), h.swapLog())
	}
	if h.calls != 5 {
		t.Errorf("%d probes, want the check before and four over the minute", h.calls)
	}
}

func TestFeedAutoPass_HoldsDuringSafeTestAndApply(t *testing.T) {
	h := newFeedHarness(t, on(), "https://feed.example/a.txt")
	h.download(plus10)
	c := h.s.committedRevision()
	h.s.applyState.mu.Lock()
	h.s.stateLocked().Live = &appliedRevision{Rev: "rev-test", At: 2, Desired: c.Desired, Materialization: c.Materialization}
	h.s.applyState.mu.Unlock()
	h.s.feedAutoPass(context.Background())
	if st := h.s.feedState("af"); st.Outcome != feedOutcomeHeld || st.Reason != feedHoldTest {
		t.Errorf("during a Safe Test: %+v", st)
	}
	h.s.applyState.mu.Lock()
	h.s.stateLocked().Live = nil
	h.s.applyState.mu.Unlock()

	h.s.applyInProgress.Store(true)
	h.s.feedAutoPass(context.Background())
	if st := h.s.feedState("af"); st.Reason != feedHoldApply {
		t.Errorf("during an Apply: %+v", st)
	}
	h.s.applyInProgress.Store(false)
	// An Apply holding the lock without having said so yet.
	h.s.applyMu.Lock()
	h.s.feedAutoPass(context.Background())
	h.s.applyMu.Unlock()
	if st := h.s.feedState("af"); st.Reason != feedHoldApply {
		t.Errorf("with the Apply lock taken: %+v", st)
	}
	if len(h.swapLog()) != 0 {
		t.Fatalf("swapped while busy: %v", h.swapLog())
	}
	if e := h.lastEvent(); e.From != feedOutcomeHeld {
		t.Errorf("event %+v", e)
	}
	// Once that has passed, the next tick puts it in.
	h.s.feedAutoPass(context.Background())
	if h.committedCIDRs() != 1010 {
		t.Error("the held update did not go in once the router was idle")
	}
}

func TestFeedAutoPass_SixHourRule(t *testing.T) {
	h := newFeedHarness(t, on(), "https://feed.example/a.txt")
	h.download(plus10)
	h.s.feedAutoPass(context.Background())
	if h.committedCIDRs() != 1010 {
		t.Fatal("first update not applied")
	}
	h.now = h.now.Add(time.Hour)
	h.download(append(append([]string{}, plus10...), feedCIDRs(6000, 3)...))
	h.s.feedAutoPass(context.Background())
	if st := h.s.feedState("af"); st.Reason != feedHoldRecent {
		t.Errorf("an hour later: %+v", st)
	}
	h.now = h.now.Add(6 * time.Hour)
	h.s.feedAutoPass(context.Background())
	if h.committedCIDRs() != 1013 {
		t.Errorf("seven hours later the update did not go in: %+v", h.s.feedState("af"))
	}
}

func TestFeedAutoPass_HoldsWhenOfflineBefore(t *testing.T) {
	h := newFeedHarness(t, on(), "https://feed.example/a.txt")
	h.download(plus10)
	h.probe = []failsafe.Health{failsafe.HealthDown}
	h.s.feedAutoPass(context.Background())
	if st := h.s.feedState("af"); st.Reason != feedHoldOffline || len(h.swapLog()) != 0 {
		t.Errorf("state %+v swaps %v", st, h.swapLog())
	}
}

// A swap that fails is put back with the same make-before-break step, never by tearing down.
func TestFeedAutoPass_FailedSwapPutsTheOldSetBack(t *testing.T) {
	h := newFeedHarness(t, on(), "https://feed.example/a.txt")
	h.download(plus10)
	h.kerr = errors.New("nft: no memory")
	h.s.feedAutoPass(context.Background())
	if got := h.swapLog(); len(got) != 2 || got[1] != "old<-new1" {
		t.Fatalf("swaps %v", got)
	}
	if st := h.s.feedState("af"); st.Outcome != feedOutcomeHeld || !strings.Contains(st.Reason, "previous one stays") {
		t.Errorf("state %+v", st)
	}
	if h.s.committedRevision().Rev != "rev-old" {
		t.Error("committed after a failed swap")
	}
}

func TestFeedAutoPass_GuardsHold(t *testing.T) {
	t.Run("downloaded over the provider", func(t *testing.T) {
		h := newFeedHarness(t, on(), "https://feed.example/a.txt")
		h.download(plus10)
		h.s.noteFeedFetch("af", h.now, h.now.Add(24*time.Hour), true, true)
		h.s.feedAutoPass(context.Background())
		if st := h.s.feedState("af"); st.Reason != feedHoldViaWAN || len(h.swapLog()) != 0 {
			t.Errorf("state %+v", st)
		}
	})
	t.Run("covers the LAN", func(t *testing.T) {
		h := newFeedHarness(t, on(), "https://feed.example/a.txt")
		h.download(append(append([]string{}, feedCIDRs(0, 1000)...), "192.168.0.0/16"))
		h.s.feedAutoPass(context.Background())
		if st := h.s.feedState("af"); !strings.Contains(st.Reason, "covers your network") || len(h.swapLog()) != 0 {
			t.Errorf("state %+v", st)
		}
		if e := h.lastEvent(); e.From != feedOutcomeHeld || !strings.Contains(e.Detail, "192.168.0.0/16") {
			t.Errorf("event %+v", e)
		}
		// Told once: the next tick with the same content adds nothing to the log.
		before := len(h.s.monitor.Events(0))
		h.s.feedAutoPass(context.Background())
		if len(h.s.monitor.Events(0)) != before {
			t.Error("the same hold was logged again")
		}
	})
	t.Run("re-sourced list", func(t *testing.T) {
		h := newFeedHarness(t, on(), "https://feed.example/a.txt")
		af := *h.list("af")
		af.CIDRSource = "https://feed.example/b.txt"
		if err := h.s.store.UpsertRoutingList(af); err != nil {
			t.Fatal(err)
		}
		h.download(plus10)
		h.s.feedAutoPass(context.Background())
		if st := h.s.feedState("af"); st.Reason != feedHoldEdited || len(h.swapLog()) != 0 {
			t.Errorf("state %+v", st)
		}
	})
}

// A feed the user typed in waits for review unless they ticked the box; a catalogue feed goes in.
func TestFeedAutoPass_DefaultsByOrigin(t *testing.T) {
	h := newFeedHarness(t, nil, "https://feed.example/a.txt")
	h.download(plus10)
	h.s.feedAutoPass(context.Background())
	if len(h.swapLog()) != 0 || h.s.feedState("af").Outcome != "" {
		t.Error("a custom feed was applied by default")
	}
	var catalog string
	for _, p := range model.RoutingPresets() {
		if p.CIDRSource != "" {
			catalog = p.CIDRSource
			break
		}
	}
	h = newFeedHarness(t, nil, catalog)
	h.download(plus10)
	h.s.feedAutoPass(context.Background())
	if h.committedCIDRs() != 1010 {
		t.Error("a catalogue feed was not applied by default")
	}
	off := false
	h = newFeedHarness(t, &off, catalog)
	h.download(plus10)
	h.s.feedAutoPass(context.Background())
	if len(h.swapLog()) != 0 {
		t.Error("a catalogue feed switched off was applied")
	}
}

// "Apply source updates only" takes every pending feed, guards aside, and nothing else.
func TestHandleRoutingFeedsApply(t *testing.T) {
	h := newFeedHarness(t, nil, "https://feed.example/a.txt")
	rec := httptest.NewRecorder()
	h.s.handleRoutingFeedsApply(rec, httptest.NewRequest(http.MethodPost, "/api/routing/feeds/apply", strings.NewReader(`{}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "no source update") {
		t.Fatalf("nothing pending: %d %s", rec.Code, rec.Body.String())
	}
	// Half the list gone: the auto-apply would hold it, the user's own click does not.
	h.download(feedCIDRs(0, 400))
	rec = httptest.NewRecorder()
	h.s.handleRoutingFeedsApply(rec, httptest.NewRequest(http.MethodPost, "/api/routing/feeds/apply", strings.NewReader(`{}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"applied":["af"]`) || h.committedCIDRs() != 400 {
		t.Fatalf("apply: %d %s, committed %d", rec.Code, rec.Body.String(), h.committedCIDRs())
	}
	if e := h.lastEvent(); e.Kind != "" {
		t.Errorf("a by-hand update went to the event log: %+v", e)
	}
	rec = httptest.NewRecorder()
	h.s.handleRoutingFeeds(rec, httptest.NewRequest(http.MethodGet, "/api/routing/feeds", nil))
	if !strings.Contains(rec.Body.String(), `"downloaded":400`) || !strings.Contains(rec.Body.String(), `"in_use":400`) ||
		!strings.Contains(rec.Body.String(), `"last_manual":true`) {
		t.Errorf("feeds: %s", rec.Body.String())
	}
}

// The setting is the daemon's preference: switching it is no change waiting for Apply.
func TestDesiredRevisionIgnoresAutoApply(t *testing.T) {
	p := model.Profile{RoutingLists: []model.RoutingList{{ID: "af", Enabled: true, Outbound: "direct", CIDRSource: "https://x.example/a"}}}
	a, err := newDesiredSnapshot(*config.Default(), p, 0)
	if err != nil {
		t.Fatal(err)
	}
	p.RoutingLists = []model.RoutingList{p.RoutingLists[0]}
	p.RoutingLists[0].AutoApply = on()
	b, err := newDesiredSnapshot(*config.Default(), p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if a.DesiredRev != b.DesiredRev {
		t.Error("switching auto-apply changed the desired revision")
	}
}

func TestParseDefaultGatewayV4(t *testing.T) {
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the sample below is a little-endian host's")
	}
	body := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"wan\t00000000\t010040640\t0003\t0\t0\t10\t00000000\n" +
		"eth1\t00000000\t0132A8C0\t0003\t0\t0\t0\t00000000\n" +
		"br0\t0032A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n"
	gw, ok := parseDefaultGatewayV4(body)
	if !ok || gw != netip.MustParseAddr("192.168.50.1") {
		t.Errorf("gateway %v %v", gw, ok)
	}
}

// Without a proxy core a list change restarts the kernel sets, not "the proxy core (sing-box)".
func TestCoreRestartsToDatapath(t *testing.T) {
	mk := func() []changeset.Change {
		return []changeset.Change{
			{Subsystem: changeset.SubRouting, Restarts: changeset.RestartsCore},
			{Subsystem: changeset.SubConnections, Restarts: changeset.RestartsCore},
			{Subsystem: changeset.SubNativeVPN, Restarts: changeset.RestartsTunnel},
			{Subsystem: changeset.SubDNS, Restarts: changeset.RestartsCore},
		}
	}
	noCore := &appliedRevision{Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, true)}
	needsCore, free := func() bool { return false }, func() bool { return true }
	c := mk()
	coreRestartsToDatapath(c, noCore, needsCore)
	if c[0].Restarts != changeset.RestartsDatapath || c[1].Restarts != changeset.RestartsCore || c[2].Restarts != changeset.RestartsTunnel || c[3].Restarts != changeset.RestartsCore {
		t.Errorf("no core, and the saved state starts one: %+v", c)
	}
	c = mk()
	coreRestartsToDatapath(c, noCore, free)
	if c[0].Restarts != changeset.RestartsDatapath || c[1].Restarts != changeset.RestartsTunnel || c[2].Restarts != changeset.RestartsTunnel || c[3].Restarts != changeset.RestartsDatapath {
		t.Errorf("no core before or after, yet the core is named: %+v", c)
	}
	withCore := &appliedRevision{Materialization: *applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, true)}
	c = mk()
	coreRestartsToDatapath(c, withCore, free)
	if c[0].Restarts != changeset.RestartsCore || c[1].Restarts != changeset.RestartsCore {
		t.Errorf("with a core the list change still restarts it: %+v", c[0])
	}
}

// With no core, a downloaded-feed row restarts nothing: the kernel sets are swapped make-before-break.
func TestFeedRowsRestartNothingWithoutCore(t *testing.T) {
	c := []changeset.Change{{Subsystem: changeset.SubRouting, Source: "external", Restarts: changeset.RestartsCore,
		RequiresServiceRestart: true, MayInterrupt: true}}
	noCore := &appliedRevision{Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, true)}
	coreRestartsToDatapath(c, noCore, func() bool { t.Error("asked about the core for a feed row"); return false })
	if c[0].Restarts != "" || c[0].RequiresServiceRestart || c[0].MayInterrupt {
		t.Fatalf("feed row %+v", c[0])
	}
}

// The guards judge the content the pass read. A refresh that writes other content before the swap is
// prepared brought something none of them saw, so it waits to be judged itself.
func TestFeedAutoPass_ContentThatChangedSinceTheGuardsWaits(t *testing.T) {
	h := newFeedHarness(t, on(), "https://feed.example/a.txt")
	h.download(plus10)
	later := append(append([]string{}, plus10...), feedCIDRs(7000, 5)...)
	wrote := false
	h.s.feedAuto.protect = func(context.Context, model.Profile) []netip.Prefix {
		if !wrote { // a "refresh now" lands while the guards are being worked out
			wrote = true
			h.download(later)
		}
		return feedProtect()
	}

	h.s.feedAutoPass(context.Background())

	if got := h.swapLog(); len(got) != 0 {
		t.Fatalf("content no guard saw was swapped in: %v", got)
	}
	if st := h.s.feedState("af"); st.Outcome != feedOutcomeHeld || st.Reason != feedHoldChanged {
		t.Fatalf("state %+v", st)
	}
	h.s.feedAutoPass(context.Background())
	if len(h.swapLog()) != 1 || h.committedCIDRs() != 1015 {
		t.Fatalf("the later content was not decided at the next pass: swaps %v, committed %d", h.swapLog(), h.committedCIDRs())
	}
}

// An outcome is about the content that went in. With a refresh landing during the check, the saved
// profile is already other content by the time it is recorded, and that content was marked applied:
// every later pass skipped it as decided, and it never went into service.
func TestFeedAutoPass_OutcomeIsForTheContentSwapped(t *testing.T) {
	h := newFeedHarness(t, on(), "https://feed.example/a.txt")
	h.download(plus10)
	swapped := feedContentKey(*h.list("af"))
	later := append(append([]string{}, plus10...), feedCIDRs(7000, 5)...)
	calls := 0
	h.s.feedAuto.probe = func(context.Context) failsafe.Health {
		if calls++; calls == 2 { // the first probe after the swap
			h.download(later)
		}
		return failsafe.HealthUp
	}

	h.s.feedAutoPass(context.Background())

	if len(h.swapLog()) != 1 || h.committedCIDRs() != 1010 {
		t.Fatalf("swaps %v, committed %d", h.swapLog(), h.committedCIDRs())
	}
	st := h.s.feedState("af")
	if st.Outcome != feedOutcomeApplied || st.Content != swapped {
		t.Fatalf("recorded %q for content %q, want applied for %q", st.Outcome, st.Content, swapped)
	}
	if st.Added != 10 {
		t.Errorf("the outcome counts %d added, want the 10 that went in", st.Added)
	}
	// The later download is decided on its own: held by the six-hour rule now, applied after it.
	h.s.feedAutoPass(context.Background())
	if st := h.s.feedState("af"); st.Outcome != feedOutcomeHeld || st.Reason != feedHoldRecent {
		t.Fatalf("the later content was not judged: %+v", st)
	}
	h.mu.Lock()
	h.now = h.now.Add(7 * time.Hour)
	h.mu.Unlock()
	h.s.feedAutoPass(context.Background())
	if len(h.swapLog()) != 2 || h.committedCIDRs() != 1015 {
		t.Fatalf("the later content never went in: swaps %v, committed %d", h.swapLog(), h.committedCIDRs())
	}
}
