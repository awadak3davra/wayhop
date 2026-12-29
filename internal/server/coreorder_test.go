package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/clash"
	"wayhop/internal/config"
	"wayhop/internal/failover"
	"wayhop/internal/model"
	"wayhop/internal/store"
)

// fakeCoreProxies is the Clash API as coreOrderTick and the failover state read it.
type fakeCoreProxies struct {
	proxies map[string]clash.Proxy
	selects []string
}

func (f *fakeCoreProxies) Proxies(context.Context) (map[string]clash.Proxy, error) {
	out := make(map[string]clash.Proxy, len(f.proxies))
	for k, v := range f.proxies {
		out[k] = v
	}
	return out, nil
}

func (f *fakeCoreProxies) Select(_ context.Context, group, name string) error {
	p := f.proxies[group]
	p.Now = name
	f.proxies[group] = p
	f.selects = append(f.selects, group+"="+name)
	return nil
}

// coreOrderServer: an in-order group [spare, nl] that the core carries as a selector, sitting on
// spare, which the monitor has seen fail three probes in a row (the default fall hysteresis).
func coreOrderServer(t *testing.T) (*Server, *fakeCoreProxies) {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	p := model.Profile{
		Endpoints: []model.Endpoint{nativeEndpoint("nl", "probea"), nativeEndpoint("spare", "probeb")},
		Groups: []model.Group{
			{ID: "ord", Name: "Ordered", Type: model.GroupFallback, Members: []string{"spare", "nl"}},
			{ID: "fast", Name: "Fastest", Type: model.GroupURLTest, Members: []string{"spare", "nl"}},
		},
	}
	if err := st.Replace(p); err != nil {
		t.Fatal(err)
	}
	m := healthWith(t, []string{"nl"}, "spare")
	for i := 0; i < 2; i++ { // two more failed probes of spare: three in a row
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		m.Run(ctx)
	}
	fake := &fakeCoreProxies{proxies: map[string]clash.Proxy{
		"ord":  {Name: "ord", Type: "Selector", Now: "spare", All: []string{"spare", "nl"}},
		"fast": {Name: "fast", Type: "URLTest", Now: "spare", All: []string{"spare", "nl"}},
	}}
	cfg.DataDir = dir // no applied record here: the core runs the saved profile
	s := &Server{cfg: cfg, store: st, monitor: m, coreOrderSel: fake, applyStateDir: dir,
		electedMemPath: filepath.Join(dir, "run", "elected.json")}
	return s, fake
}

func TestCoreOrderTickMovesTheSelectorAndReportsTheGroup(t *testing.T) {
	s, fake := coreOrderServer(t)
	s.coreOrderTick(context.Background())
	if len(fake.selects) != 1 || fake.selects[0] != "ord=nl" {
		t.Fatalf("selects %v, want ord=nl only (the urltest group is sing-box's own)", fake.selects)
	}
	// The switch is in the failover log the Telegram bot's switch alerts read.
	found := false
	for _, ev := range s.monitor.Events(0) {
		if ev.Kind == "switch" && ev.ID == "ord" && ev.From == "spare" && ev.To == "nl" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no switch event for ord: %+v", s.monitor.Events(0))
	}
	// The elected member is remembered in the RAM file for a daemon restart.
	b, err := os.ReadFile(filepath.Join(filepath.Dir(s.electedMemPath), "elected-core.json"))
	if err != nil || !strings.Contains(string(b), `"nl"`) {
		t.Fatalf("memory file: %s %v", b, err)
	}

	rec := httptest.NewRecorder()
	s.handleFailoverState(rec, httptest.NewRequest(http.MethodGet, "/api/failover/state", nil))
	var body struct {
		Elected map[string]string `json:"elected"`
		Self    []string          `json:"self_switching_groups"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Self) != 1 || body.Self[0] != "ord" || body.Elected["ord"] != "nl" {
		t.Fatalf("failover state: %+v", body)
	}
	// A second tick changes nothing.
	s.coreOrderTick(context.Background())
	if len(fake.selects) != 1 {
		t.Fatalf("selects %v after a quiet tick", fake.selects)
	}
}

func TestCoreOrderTickLeavesAnUnappliedUrltestCoreAlone(t *testing.T) {
	s, fake := coreOrderServer(t)
	// The core still runs the group as urltest (the profile was not applied since the change).
	p := fake.proxies["ord"]
	p.Type = "URLTest"
	fake.proxies["ord"] = p
	s.coreOrderTick(context.Background())
	if len(fake.selects) != 0 || len(s.selfSwitchingGroups()) != 0 {
		t.Fatalf("selects %v self %v", fake.selects, s.selfSwitchingGroups())
	}
}

// A "fastest" group the core holds as a selector is moved like an order, by its own rule and tolerance;
// a manual one never.
func TestCoreOrderTickMovesAFastestGroup(t *testing.T) {
	s, fake := coreOrderServer(t)
	fake.proxies["fast"] = clash.Proxy{Name: "fast", Type: "Selector", Now: "spare", All: []string{"spare", "nl"}}
	s.coreOrderTick(context.Background())
	if !slices.Contains(fake.selects, "fast=nl") {
		t.Fatalf("selects %v, want fast=nl", fake.selects)
	}
	if got := s.selfSwitchingGroups(); !slices.Equal(got, []string{"fast", "ord"}) {
		t.Fatalf("self-switching groups %v", got)
	}
	groups := coreOrderGroups([]*model.Profile{{Groups: []model.Group{
		{ID: "f", Type: model.GroupURLTest, Members: []string{"a"}, Test: &model.Health{Tolerance: 120, FailCycles: 5}},
		{ID: "o", Type: model.GroupFallback, Members: []string{"a"}, Test: &model.Health{Tolerance: 120, FailbackMin: 2}},
		{ID: "m", Type: model.GroupSelector, Members: []string{"a"}},
	}}}, map[string]clash.Proxy{"f": {Type: "Selector", All: []string{"a"}}, "o": {Type: "Selector", All: []string{"a"}}, "m": {Type: "Selector", All: []string{"a"}}})
	want := []failover.CoreGroup{
		{ID: "f", Policy: failover.PolicyLatency, Members: []string{"a"}, Cfg: failover.Config{ToleranceMs: 120, FailCycles: 5}},
		{ID: "o", Members: []string{"a"}, Cfg: failover.Config{FailbackHoldMS: 120_000}},
	}
	if !reflect.DeepEqual(groups, want) {
		t.Fatalf("groups %+v, want %+v", groups, want)
	}
}

// The loop decides as soon as the monitor has finished a round, not on its next turn.
func TestCoreOrderLoopFollowsTheMonitor(t *testing.T) {
	s, fake := coreOrderServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.coreOrderLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	for i := 0; i < 200; i++ { // a round of the monitor ends; again until the loop has named itself
		rctx, stop := context.WithCancel(context.Background())
		stop()
		s.monitor.Run(rctx)
		time.Sleep(10 * time.Millisecond)
		if len(s.coreOrderElector().Owned()) > 0 {
			return
		}
	}
	t.Fatalf("no decision within two seconds of rounds; selects %v", fake.selects)
}

func TestCoreOrderTickDemoDoesNothing(t *testing.T) {
	s, fake := coreOrderServer(t)
	s.cfg.Demo = true
	s.coreOrderTick(context.Background())
	if len(fake.selects) != 0 {
		t.Fatalf("demo selected %v", fake.selects)
	}
}

// The core's member order is the one it runs; settings come from the first profile that has the group.
func TestCoreOrderGroupsFromTheRunningCore(t *testing.T) {
	applied := &model.Profile{Groups: []model.Group{{ID: "ord", Name: "Applied", Type: model.GroupFallback,
		Members: []string{"a", "b"}, Test: &model.Health{FailCycles: 2, FailbackMin: 1}}}}
	saved := &model.Profile{Groups: []model.Group{
		{ID: "ord", Name: "Saved", Type: model.GroupFallback, Members: []string{"b", "a"}},
		{ID: "man", Name: "Manual", Type: model.GroupSelector, Members: []string{"a", "b"}},
	}}
	proxies := map[string]clash.Proxy{
		"ord": {Type: "Selector", All: []string{"a", "b"}},
		"man": {Type: "Selector", All: []string{"a", "b"}},
	}
	got := coreOrderGroups([]*model.Profile{applied, saved}, proxies)
	if len(got) != 1 || got[0].Name != "Applied" || got[0].Members[0] != "a" || got[0].Cfg.FailCycles != 2 || got[0].Cfg.FailbackHoldMS != 60_000 {
		t.Fatalf("groups %+v", got)
	}
	// Defaults: fail cycles 0 (the elector's 3), failback 5 min.
	got = coreOrderGroups([]*model.Profile{saved}, proxies)
	if len(got) != 1 || got[0].Cfg.FailCycles != 0 || got[0].Cfg.FailbackHoldMS != 5*60_000 {
		t.Fatalf("defaults %+v", got)
	}
}
