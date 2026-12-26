package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// coreguardtest_profile is a committed configuration that hands lists, a rule, the default and DNS to
// the core: a VLESS exit only sing-box carries, a WireGuard tunnel the kernel carries, a group of both,
// a kill-switched group of the VLESS exit alone.
func coreguardtest_profile() model.Profile {
	return model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "v1", Name: "NL vless", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "198.51.100.1", Port: 443, Enabled: true,
				Params: map[string]any{"uuid": "11111111-2222-3333-4444-555555555555"}},
			applytest_wireguardEndpoint("w1"),
		},
		Groups: []model.Group{
			{ID: "g", Name: "both", Type: model.GroupType("urltest"), Members: []string{"v1", "w1"}},
			{ID: "ks", Name: "safe", Type: model.GroupType("selector"), Members: []string{"v1"}, KillSwitch: true},
		},
		Rules: []model.Rule{
			{ID: "r1", IPCIDR: []string{"203.0.113.0/24"}, Outbound: "v1"},
			{ID: "def", Default: true, Outbound: "v1"},
		},
		RoutingLists: []model.RoutingList{
			{ID: "github", Name: "GitHub", Manual: []string{"github.com"}, Outbound: "v1", Enabled: true},
			{ID: "bank", Name: "Bank", Manual: []string{"198.18.50.0/24"}, Outbound: "ks", Enabled: true},
			{ID: "mixed", Name: "Mixed", Manual: []string{"mixed.example"}, Outbound: "g", Enabled: true},
			{ID: "wg", Name: "Tunnel", Manual: []string{"192.0.2.0/24"}, Outbound: "w1", Enabled: true},
		},
		DNS: &model.DNSSettings{Enabled: true, ServeClients: true, Final: "doh",
			Servers: []model.DNSServer{
				{Tag: "doh", Type: "https", Server: "1.1.1.1", Enabled: true},
				{Tag: "plain", Type: "udp", Server: "9.9.9.9", Enabled: true},
			},
			Rules: []model.DNSRule{{ID: "d1", Domain: []string{"example.com"}, Server: "doh"}},
		},
	}
}

var coreguardtest_required = []string{"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "socks", "http"}

// The core-free form: core-only lists take the router's route, a kill-switched one is blocked, a
// group keeps its kernel member, the default goes direct, DNS goes to servers the router speaks, and
// the source profile is not touched.
func TestCoreFreeProfileMovesWhatNeedsTheCore(t *testing.T) {
	src := coreguardtest_profile()
	before, _ := json.Marshal(src)
	p, _, moved, err := coreFreeProfile(src, *config.Default(), coreguardtest_required, false)
	if err != nil {
		t.Fatal(err)
	}
	if after, _ := json.Marshal(src); string(after) != string(before) {
		t.Fatal("coreFreeProfile modified its source profile (store profiles are read-only)")
	}
	if e := p.EndpointByID("v1"); e == nil || e.Enabled {
		t.Fatalf("the VLESS exit is not paused: %+v", e)
	}
	if e := p.EndpointByID("w1"); e == nil || !e.Enabled {
		t.Fatalf("the WireGuard tunnel was touched: %+v", e)
	}
	lists := map[string]model.RoutingList{}
	for _, rl := range p.RoutingLists {
		lists[rl.ID] = rl
	}
	if l := lists["github"]; l.Enabled {
		t.Fatalf("a core-only list without a kill switch must take the router's route (off): %+v", l)
	}
	if l := lists["bank"]; !l.Enabled || l.Outbound != model.OutboundBlock {
		t.Fatalf("a kill-switched core-only list must stay blocked, never reach the WAN: %+v", l)
	}
	if l := lists["mixed"]; !l.Enabled || l.Outbound != "g" {
		t.Fatalf("a list through a group with a kernel member changed: %+v", l)
	}
	if l := lists["wg"]; !l.Enabled || l.Outbound != "w1" {
		t.Fatalf("a kernel list changed: %+v", l)
	}
	if g := p.GroupByID("g"); g == nil || !reflect.DeepEqual(g.Members, []string{"w1"}) {
		t.Fatalf("the mixed group must keep its kernel member only: %+v", g)
	}
	if p.GroupByID("ks") != nil {
		t.Fatal("a group with nothing the router carries must go")
	}
	for _, r := range p.Rules {
		switch r.ID {
		case "r1":
			if !r.Disabled {
				t.Fatalf("a core-only rule must take the router's route: %+v", r)
			}
		case "def":
			if r.Outbound != model.OutboundDirect {
				t.Fatalf("the default through the core must go direct: %+v", r)
			}
		}
	}
	d := p.DNS
	if d == nil || !d.Enabled || d.ServeClients || d.Final != "" {
		t.Fatalf("DNS = %+v", d)
	}
	for _, sv := range d.Servers {
		if sv.Tag == "doh" && sv.Enabled {
			t.Fatal("an encrypted server only the core speaks stays enabled")
		}
		if sv.Tag == "plain" && !sv.Enabled {
			t.Fatal("the plain server was switched off")
		}
	}
	if !d.Rules[0].Disabled {
		t.Fatal("a DNS rule to a server that went stays enabled")
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("the form does not validate: %v", err)
	}
	text := strings.Join(moved, "; ")
	for _, want := range []string{`list "GitHub" takes the router's own route`, `list "Bank" is blocked (kill switch)`,
		`"NL vless"`, "default route goes straight out", `"doh"`} {
		if !strings.Contains(text, want) {
			t.Errorf("moved %q lacks %q", text, want)
		}
	}
}

// Under KeeneticOS's own DoH forwarder an encrypted server to an IP literal is no reason for the core.
func TestCoreFreeProfileKeepsDNSTheNativeResolverSpeaks(t *testing.T) {
	p, _, _, err := coreFreeProfile(coreguardtest_profile(), *config.Default(), coreguardtest_required, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, sv := range p.DNS.Servers {
		if sv.Tag == "doh" && !sv.Enabled {
			t.Fatal("a DoH server the native resolver speaks was switched off")
		}
	}
}

// coreguardtest_server is applytest_server with a committed revision that runs the core and a kernel
// plane, a controllable core observation and a fake form builder.
type coreguardtest_env struct {
	s         *Server
	fake      *applytest_ops
	committed *appliedRevision
	mu        sync.Mutex
	obs       coreObservation
	builds    int
	buildErr  error
}

func coreguardtest_server(t *testing.T) *coreguardtest_env {
	t.Helper()
	s, fake := applytest_server(t)
	env := &coreguardtest_env{s: s, fake: fake, obs: coreObservation{Present: true, Desired: true, Alive: true}}
	committed := &appliedRevision{Rev: "committed-rev", At: 1,
		Materialization: *applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)}
	s.recordApplied(true, committed)
	env.committed = s.committedRevision()
	s.coreGuardObserveOf = func() coreObservation {
		env.mu.Lock()
		defer env.mu.Unlock()
		return env.obs
	}
	s.coreGuardBuildOf = func(_ context.Context, c *appliedRevision) (*coreGuardForm, error) {
		env.mu.Lock()
		defer env.mu.Unlock()
		env.builds++
		if env.buildErr != nil {
			return nil, env.buildErr
		}
		return &coreGuardForm{Rev: &appliedRevision{Rev: c.Rev, At: c.At, Desired: c.Desired,
			Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)},
			Moved: []string{`list "GitHub" takes the router's own route`}}, nil
	}
	fake.reset()
	return env
}

func (e *coreguardtest_env) set(o coreObservation) {
	e.mu.Lock()
	e.obs = o
	e.mu.Unlock()
}

// The binary gone: the guard runs the core-free form, the baselines name it, the committed revision is
// untouched and the state says what moved; back: the committed revision runs again.
func TestCoreGuardEngagesWhenTheBinaryIsGoneAndLiftsWhenItIsBack(t *testing.T) {
	env := coreguardtest_server(t)
	s := env.s
	ctx := context.Background()
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() != nil || len(env.fake.snapshot()) != 0 {
		t.Fatal("the guard acted on a core that runs")
	}

	env.set(coreObservation{Present: false})
	s.coreGuardTick(ctx)
	g := s.coreGuardRecordNow()
	if g == nil || g.Reason != coreGuardAbsent {
		t.Fatalf("guard after the binary went = %+v", g)
	}
	calls := env.fake.snapshot()
	if !routingtest_has(calls, "core:ensure_absent") || !routingtest_has(calls, "kernel:ensure_present") {
		t.Fatalf("engaging did not run the core-free form: %v", calls)
	}
	if s.committedRevision() != env.committed {
		t.Fatal("engaging changed the committed revision")
	}
	if b := s.appliedBaseline(); b != g.Form {
		t.Fatal("appliedBaseline does not name the form the router runs")
	}
	if b := s.supervisedBaseline(); b != g.Form {
		t.Fatal("supervisedBaseline does not name the form the router runs")
	}
	if b := s.rollbackBase(); b != g.Form {
		t.Fatal("a Test would roll back to a committed revision whose core cannot run")
	}
	if !s.coreFreeDatapath() {
		t.Fatal("coreFreeDatapath must follow the form (no core runs on purpose)")
	}
	v := s.coreGuardStateView()
	if v == nil || !v.Engaged || !strings.Contains(v.Message, "sing-box is not installed") || !strings.Contains(v.Message, "GitHub") {
		t.Fatalf("state view = %+v", v)
	}

	// Still absent: nothing more happens.
	env.fake.reset()
	s.coreGuardTick(ctx)
	if len(env.fake.snapshot()) != 0 {
		t.Fatalf("an engaged guard re-ran with the binary still gone: %v", env.fake.snapshot())
	}

	// Installed again: the committed revision is put back over the form.
	env.set(coreObservation{Present: true})
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() != nil {
		t.Fatal("the guard did not lift once the binary was back")
	}
	if !routingtest_has(env.fake.snapshot(), "core:ensure_present") {
		t.Fatalf("lifting did not start the core: %v", env.fake.snapshot())
	}
	if s.appliedBaseline() != env.committed || s.supervisedBaseline() != env.committed {
		t.Fatal("after lifting, the baselines must name the committed revision")
	}
	if s.coreGuardStateView() != nil {
		t.Fatal("a lifted guard still reports itself")
	}
}

// A desired core that is down: the watchdog's crash-restart gets coreGuardGrace before the guard acts;
// the lift is an attempt, retried on a growing interval when the core still will not start.
func TestCoreGuardWaitsOutTheWatchdogForADownCore(t *testing.T) {
	env := coreguardtest_server(t)
	s := env.s
	ctx := context.Background()
	env.set(coreObservation{Present: true, Desired: true, Alive: false, DownFor: coreGuardGrace - time.Second})
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() != nil {
		t.Fatal("the guard engaged inside the watchdog's grace")
	}
	env.set(coreObservation{Present: true, Desired: true, Alive: false, DownFor: coreGuardGrace})
	s.coreGuardTick(ctx)
	g := s.coreGuardRecordNow()
	if g == nil || g.Reason != coreGuardDown {
		t.Fatalf("guard after the grace = %+v", g)
	}
	// The form stopped the core, so it is not desired now; the lift waits for its interval.
	env.set(coreObservation{Present: true})
	env.fake.reset()
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() == nil || len(env.fake.snapshot()) != 0 {
		t.Fatal("a guard for a down core lifted before its retry interval")
	}
	// Due: the attempt fails (the core will not start), so the form goes back and the guard stays.
	s.coreGuard.mu.Lock()
	s.coreGuard.nextLift = time.Time{}
	s.coreGuard.mu.Unlock()
	env.fake.coreErr = errors.New("sing-box exited at once")
	env.fake.failOnce = true
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() == nil {
		t.Fatal("a failed lift dropped the guard")
	}
	calls := env.fake.snapshot()
	if calls[len(calls)-1] == "core:ensure_present" || !routingtest_has(calls, "core:ensure_absent") {
		t.Fatalf("a failed lift must put the form back: %v", calls)
	}
	s.coreGuard.mu.Lock()
	wait := time.Until(s.coreGuard.nextLift)
	s.coreGuard.mu.Unlock()
	if wait < coreGuardLiftFirst {
		t.Fatalf("the next lift is due in %s, want at least %s", wait, coreGuardLiftFirst)
	}
	if v := s.coreGuardStateView(); v == nil || v.Error == "" {
		t.Fatalf("a failed lift is not reported: %+v", v)
	}
}

// No core-free form: nothing changes, the reason is reported, and the same build is not redone every
// tick.
func TestCoreGuardRefusalChangesNothing(t *testing.T) {
	env := coreguardtest_server(t)
	s := env.s
	env.buildErr = errors.New(`the "tun" routing mode still needs it`)
	env.set(coreObservation{Present: false})
	s.coreGuardTick(context.Background())
	s.coreGuardTick(context.Background())
	if s.coreGuardRecordNow() != nil || len(env.fake.snapshot()) != 0 {
		t.Fatalf("a refused guard changed the router: %v", env.fake.snapshot())
	}
	if env.builds != 1 {
		t.Fatalf("builds = %d, want 1 (the retry waits)", env.builds)
	}
	if v := s.coreGuardStateView(); v == nil || v.Engaged || !strings.Contains(v.Error, "tun") {
		t.Fatalf("state view = %+v", v)
	}
}

// The guard stays out of routing switched off, a live Test, the demo and an Apply in progress.
func TestCoreGuardStaysOutOfTheOtherStates(t *testing.T) {
	cases := map[string]func(*coreguardtest_env){
		"routing off": func(e *coreguardtest_env) {
			e.s.publishRoutingOff(&routingOffRecord{At: 1, By: routingByPanel}, false)
		},
		"test live": func(e *coreguardtest_env) {
			e.s.recordApplied(false, &appliedRevision{Rev: "test", At: 2,
				Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)})
		},
		"demo":            func(e *coreguardtest_env) { e.s.cfg.Demo = true },
		"apply in flight": func(e *coreguardtest_env) { e.s.applyInProgress.Store(true) },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			env := coreguardtest_server(t)
			setup(env)
			env.fake.reset()
			env.set(coreObservation{Present: false})
			env.s.coreGuardTick(context.Background())
			if env.s.coreGuardRecordNow() != nil || env.builds != 0 || len(env.fake.snapshot()) != 0 {
				t.Fatalf("the guard acted: builds %d, calls %v", env.builds, env.fake.snapshot())
			}
		})
	}
}

// A new committed revision (Apply with save, Keep) replaces what the guard stood in for; a Test runs
// over the form and its rollback goes back to the form.
func TestCoreGuardFollowsTheRecord(t *testing.T) {
	env := coreguardtest_server(t)
	s := env.s
	env.set(coreObservation{Present: false})
	s.coreGuardTick(context.Background())
	g := s.coreGuardRecordNow()
	if g == nil {
		t.Fatal("not engaged")
	}
	test := &appliedRevision{Rev: "test", At: 2,
		Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)}
	s.recordApplied(false, test)
	if s.coreGuardRecordNow() == nil || s.rollbackBase() != g.Form {
		t.Fatal("a Test must keep the guard, with the form as its rollback target")
	}
	s.recordRollback()
	if s.appliedBaseline() != g.Form {
		t.Fatal("after the Test's rollback the form runs again")
	}
	next := &appliedRevision{Rev: "next", At: 3,
		Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)}
	s.recordApplied(true, next)
	if s.coreGuardRecordNow() != nil || s.appliedBaseline().Rev != "next" {
		t.Fatal("a saved Apply must replace the guard")
	}
}

// Boot converge stands down while the guard runs the form, and an install lifts it.
func TestCoreGuardBootAndInstall(t *testing.T) {
	env := coreguardtest_server(t)
	s := env.s
	ctx := context.Background()
	env.set(coreObservation{Present: false})
	if !s.coreGuardOnBoot(ctx, env.committed) {
		t.Fatal("boot with the binary gone did not engage the guard")
	}
	env.fake.reset()
	if done, err := s.convergeOnBootOnce(ctx, env.committed); !done || err != nil {
		t.Fatalf("boot converge retry = %v, %v", done, err)
	}
	if len(env.fake.snapshot()) != 0 {
		t.Fatalf("boot converge ran over the guard's form: %v", env.fake.snapshot())
	}
	env.set(coreObservation{Present: true})
	if ok, err := s.convergeAfterInstall(ctx); !ok || err != nil {
		t.Fatalf("convergeAfterInstall = %v, %v", ok, err)
	}
	if s.coreGuardRecordNow() != nil || !routingtest_has(env.fake.snapshot(), "core:ensure_present") {
		t.Fatalf("an install did not lift the guard: %v", env.fake.snapshot())
	}
}

// Routing off removes the form's plane and drops the guard; switching on with the binary still gone
// runs the form instead of failing at the core step.
func TestCoreGuardAndTheRoutingSwitch(t *testing.T) {
	env := coreguardtest_server(t)
	s := env.s
	ctx := context.Background()
	env.set(coreObservation{Present: false})
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() == nil {
		t.Fatal("not engaged")
	}
	if _, err := s.setRouting(ctx, false, routingByPanel); err != nil {
		t.Fatalf("switch off: %v", err)
	}
	if s.coreGuardRecordNow() != nil {
		t.Fatal("routing off kept the guard")
	}
	env.fake.reset()
	if _, err := s.setRouting(ctx, true, routingByPanel); err != nil {
		t.Fatalf("switch on: %v", err)
	}
	if s.routingIsOff() || s.coreGuardRecordNow() == nil {
		t.Fatalf("switching on with the binary gone: off=%v guard=%v", s.routingIsOff(), s.coreGuardRecordNow())
	}
	if routingtest_has(env.fake.snapshot(), "core:ensure_present") {
		t.Fatalf("switching on tried to start a core that is not there: %v", env.fake.snapshot())
	}
}

// One alert when the guard engages and one when it lifts, through the existing webhook path.
func TestCoreGuardAlertsOnEngageAndLift(t *testing.T) {
	got := make(chan string, 4)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		got <- body.Text
	}))
	defer ts.Close()
	env := coreguardtest_server(t)
	s := env.s
	s.allowInternalFetch = true
	s.cfg.Watchdog.NotifyURL = ts.URL
	wait := func(want string) {
		t.Helper()
		select {
		case msg := <-got:
			if !strings.Contains(msg, want) {
				t.Fatalf("alert %q lacks %q", msg, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no alert containing %q", want)
		}
	}
	env.set(coreObservation{Present: false})
	s.coreGuardTick(context.Background())
	wait("moved what needed it off the core")
	s.coreGuardTick(context.Background())
	env.set(coreObservation{Present: true})
	s.coreGuardTick(context.Background())
	wait("the full configuration runs again")
	select {
	case msg := <-got:
		t.Fatalf("an extra alert: %q", msg)
	case <-time.After(300 * time.Millisecond):
	}
}

// The kick never blocks, however often the removal asks.
func TestCoreGuardKickDoesNotBlock(t *testing.T) {
	s := &Server{}
	for i := 0; i < 5; i++ {
		s.kickCoreGuard()
	}
}

// The real build: the form of an OpenWrt-style fast-mode configuration with a VLESS list compiles
// through the Apply predicate and materialize into a plan that runs no core.
func TestCoreGuardBuildsACoreFreeMaterialization(t *testing.T) {
	s, _ := applytest_server(t)
	s.cfg.RoutingMode = "fast"
	prof := model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "v1", Name: "NL vless", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "198.51.100.1", Port: 443, Enabled: true,
				Params: map[string]any{"uuid": "11111111-2222-3333-4444-555555555555"}},
			{ID: "w1", Name: "wg0", Engine: model.EngineExternal, Protocol: model.ProtoWireGuard, Owner: model.OwnerExternal, Enabled: true,
				Params: map[string]any{"interface": "lo"}}, // an interface the test host has
		},
		RoutingLists: []model.RoutingList{
			{ID: "github", Name: "GitHub", Manual: []string{"198.51.100.0/24"}, Outbound: "v1", Enabled: true},
			{ID: "wg", Name: "Tunnel", Manual: []string{"192.0.2.0/24"}, Outbound: "w1", Enabled: true},
		},
	}
	cfg := s.config()
	if !s.datapathRequiresCore(cfg, prof) {
		t.Fatal("fixture: the committed configuration must need the core")
	}
	committed := &appliedRevision{Rev: "c", At: 1, Desired: &appliedDesired{Profile: prof, Config: cfg},
		Materialization: *applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)}
	form, err := s.buildCoreGuardForm(context.Background(), committed)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if form.Rev.Materialization.Core.Action != ExecutionEnsureAbsent {
		t.Fatalf("the form runs a core: %+v", form.Rev.Materialization.Core.Action)
	}
	if form.Rev.Desired != committed.Desired || form.Rev.Rev != committed.Rev {
		t.Fatal("the form must carry the committed revision's identity and desired state")
	}
	if !strings.Contains(strings.Join(form.Moved, "; "), `"GitHub"`) {
		t.Fatalf("moved = %v", form.Moved)
	}
	// A mode whose datapath is the core has no core-free form: refused, not guessed.
	committed.Desired.Config.RoutingMode = "tun"
	if _, err := s.buildCoreGuardForm(context.Background(), committed); err == nil || !strings.Contains(err.Error(), "tun") {
		t.Fatalf("tun mode: err = %v", err)
	}
}

// Gap C: a kill-switched default route has no core-free form (the kernel plane has no catch-all
// block); the guard says so precisely instead of naming the routing mode, and a default that only
// goes direct in the form is unaffected.
func TestCoreGuardKillSwitchedDefaultKeepsTheConfiguration(t *testing.T) {
	src := coreguardtest_ks(nil, []model.Rule{{ID: "def", Default: true, Outbound: "ks"}})
	form, _, moved, err := coreFreeProfile(src, *config.Default(), coreguardtest_required, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(moved, "; "), "the default route is blocked (kill switch)") {
		t.Fatalf("moved = %v", moved)
	}
	if why := killSwitchedDefault(form); !strings.Contains(why, "default route is under a kill switch") || !strings.Contains(why, "fail closed") {
		t.Fatalf("why = %q", why)
	}
	plain := coreguardtest_ks(nil, []model.Rule{{ID: "def", Default: true, Outbound: "v1"}})
	form, _, _, err = coreFreeProfile(plain, *config.Default(), coreguardtest_required, false)
	if err != nil {
		t.Fatal(err)
	}
	if why := killSwitchedDefault(form); why != "" {
		t.Fatalf("a default without a kill switch: %q", why)
	}
}

// The materialized form of an OpenWrt fast configuration with a kill-switched name list: the form
// blocks the list, its plan refuses the list's names, the fast plane's dnsmasq snippet says so
// (NXDOMAIN) instead of resolving them by the provider, and no core runs.
func TestCoreGuardFormRefusesKillSwitchedNames(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, func(_ *config.Config, p *model.Profile) {
		p.Endpoints = append(p.Endpoints, model.Endpoint{ID: "v1", Name: "NL vless", Engine: model.EngineSingBox,
			Protocol: model.ProtoVLESS, Server: "198.51.100.1", Port: 443, Enabled: true,
			Params: map[string]any{"uuid": "11111111-2222-3333-4444-555555555555"}})
		p.Groups = []model.Group{{ID: "ks", Name: "safe", Type: model.GroupType("selector"), Members: []string{"v1"}, KillSwitch: true}}
		p.RoutingLists = []model.RoutingList{
			{ID: "domains", Name: "Domains", Enabled: true, Outbound: "awg", Manual: []string{"openai.com"}},
			{ID: "bank", Name: "Bank", Enabled: true, Outbound: "ks", Manual: []string{"bank.example", "198.18.50.0/24"}},
		}
	})
	src := f.desired.Profile
	form, cfg, _, err := coreFreeProfile(src, f.desired.Config, coreguardtest_required, false)
	if err != nil {
		t.Fatal(err)
	}
	refusal, err := coreFreeRefusals(src, form, nil)
	if err != nil || refusal.empty() {
		t.Fatalf("refusal = %+v, %v", refusal, err)
	}
	if err := form.Validate(); err != nil {
		t.Fatalf("form: %v", err)
	}
	if f.server.datapathRequiresCore(cfg, form) {
		t.Fatal("the form still needs the core")
	}
	desired, err := newDesiredSnapshot(cfg, form, 1)
	if err != nil {
		t.Fatal(err)
	}
	f.desired = desired
	options := f.server.pbrCompileOptions(desired.Config)
	options.RefuseNames, options.RefuseAllNames = refusal.Names, refusal.All
	m, _, err := materialize(materializeInput{desired: desired, host: f.facts, kernelOptions: &options})
	if err != nil {
		t.Fatalf("materialize: %v", err)
	}
	if m.Core.Action != ExecutionEnsureAbsent {
		t.Fatalf("the form runs a core: %v", m.Core.Action)
	}
	if why := formRefusesNames(&m, refusal); why != "" {
		t.Fatalf("formRefusesNames: %s", why)
	}
	plan := m.kernelPlan()
	if !reflect.DeepEqual(plan.RefusedNames, []string{"bank.example"}) || plan.RefuseAllNames {
		t.Fatalf("plan refusal = %v / %v", plan.RefusedNames, plan.RefuseAllNames)
	}
	snippet := plan.RenderFastDnsmasq(nil)
	if !strings.Contains(snippet, "\naddress=/bank.example/\n") || strings.Contains(snippet, "nftset=/bank.example/") {
		t.Fatalf("snippet does not refuse the kill-switched names:\n%s", snippet)
	}
	if !strings.Contains(snippet, "nftset=/openai.com/") {
		t.Fatalf("snippet lost the other list's names:\n%s", snippet)
	}
	// The same plan without its kernel plane cannot refuse: the guard keeps the configuration.
	m.Kernel.Plan = nil
	if why := formRefusesNames(&m, refusal); why == "" {
		t.Fatal("a materialization without a kernel plan was said to refuse names")
	}
}

// Gap A: a kill-switched remote rule-set list whose content WayHop decoded (or read back from flash)
// is protected instead of refused as a form: the form blocks it, the plan names it for refusal, the
// snippet refuses its names from the RAM copy and its prefixes still fill the blocked zone's sets.
func TestCoreGuardFormRefusesKillSwitchedRemoteList(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, func(_ *config.Config, p *model.Profile) {
		p.Endpoints = append(p.Endpoints, model.Endpoint{ID: "v1", Name: "NL vless", Engine: model.EngineSingBox,
			Protocol: model.ProtoVLESS, Server: "198.51.100.1", Port: 443, Enabled: true,
			Params: map[string]any{"uuid": "11111111-2222-3333-4444-555555555555"}})
		p.Groups = []model.Group{{ID: "ks", Name: "safe", Type: model.GroupType("selector"), Members: []string{"v1"}, KillSwitch: true}}
		p.RoutingLists[1].Outbound = "ks"
	})
	// The copy on flash (remotepersist.go) is what lets the plane hold the list without the core.
	f.server.persistRemoteLists(time.Now())
	src := f.desired.Profile
	form, cfg, _, err := coreFreeProfile(src, f.desired.Config, coreguardtest_required, false)
	if err != nil {
		t.Fatal(err)
	}
	if rl := form.RoutingListByID("remote"); rl == nil || rl.Outbound != model.OutboundBlock {
		t.Fatalf("the kill-switched remote list is not blocked: %+v", rl)
	}
	// Without its content the guard keeps the committed configuration and says why.
	if _, err := coreFreeRefusals(src, form, nil); err == nil || !strings.Contains(err.Error(), "has not loaded") {
		t.Fatalf("no content: err = %v", err)
	}
	refusal, err := coreFreeRefusals(src, form, f.server.guardRemoteContent)
	if err != nil || !reflect.DeepEqual(refusal.RemoteLists, []string{"remote"}) || len(refusal.Names) != 0 {
		t.Fatalf("refusal = %+v, %v", refusal, err)
	}
	desired, err := newDesiredSnapshot(cfg, form, 1)
	if err != nil {
		t.Fatal(err)
	}
	options := f.server.pbrCompileOptions(desired.Config)
	options.RefuseRemoteLists = refusal.RemoteLists
	m, _, err := materialize(materializeInput{desired: desired, host: f.facts, kernelOptions: &options})
	if err != nil {
		t.Fatalf("materialize: %v", err)
	}
	if m.Core.Action != ExecutionEnsureAbsent {
		t.Fatalf("the form runs a core: %v", m.Core.Action)
	}
	if why := formRefusesNames(&m, refusal); why != "" {
		t.Fatalf("formRefusesNames: %s", why)
	}
	plan := m.kernelPlan()
	names, sets, _ := f.server.planRemote(plan)
	snippet := plan.RenderFastDnsmasq(names)
	if !strings.Contains(snippet, "\naddress=/remote.example/\n") || strings.Contains(snippet, "nftset=/remote.example/") {
		t.Fatalf("snippet does not refuse the remote list's names:\n%s", snippet)
	}
	if el := plan.RenderRemoteElements(sets); !strings.Contains(el, "203.0.113.0/24") {
		t.Fatalf("the blocked remote list lost its prefixes:\n%s", el)
	}
	// A plan that does not carry the list's content cannot refuse it.
	options.RefuseRemoteLists = nil
	m2, _, err := materialize(materializeInput{desired: desired, host: f.facts, kernelOptions: &options})
	if err != nil {
		t.Fatal(err)
	}
	if why := formRefusesNames(&m2, refusal); why == "" {
		t.Fatal("a plan without the remote refusal was said to refuse it")
	}
	// Content with matchers dnsmasq cannot express keeps the committed configuration.
	f.server.fastDNS.mu.Lock()
	e := f.server.fastDNS.remote["remote"]
	e.set.Unrepresentable = []string{"domain_regex"}
	f.server.fastDNS.remote["remote"] = e
	f.server.fastDNS.mu.Unlock()
	if _, err := coreFreeRefusals(src, form, f.server.guardRemoteContent); err == nil || !strings.Contains(err.Error(), "domain_regex") {
		t.Fatalf("unrepresentable content: err = %v", err)
	}
}

// A core that starts on the lift and goes down again waits twice as long for the next lift.
func TestCoreGuardBacksOffACoreThatKeepsGoingDown(t *testing.T) {
	env := coreguardtest_server(t)
	s := env.s
	ctx := context.Background()
	down := coreObservation{Present: true, Desired: true, Alive: false, DownFor: coreGuardGrace}
	env.set(down)
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() == nil {
		t.Fatal("not engaged")
	}
	s.coreGuard.mu.Lock()
	s.coreGuard.nextLift = time.Time{}
	s.coreGuard.mu.Unlock()
	env.set(coreObservation{Present: true})
	s.coreGuardTick(ctx) // lifts: the core starts
	if s.coreGuardRecordNow() != nil {
		t.Fatal("did not lift")
	}
	env.set(down) // and goes down again
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() == nil {
		t.Fatal("did not engage again")
	}
	s.coreGuard.mu.Lock()
	wait := time.Until(s.coreGuard.nextLift)
	s.coreGuard.mu.Unlock()
	if wait < 2*coreGuardLiftFirst-time.Minute {
		t.Fatalf("second lift due in %s, want about %s", wait, 2*coreGuardLiftFirst)
	}
}

// coreguardtest_ks is a VLESS exit under a kill-switched selector beside a kernel tunnel, for the kill
// switch reaching a list through a candidate or a nested group.
func coreguardtest_ks(lists []model.RoutingList, rules []model.Rule) model.Profile {
	p := coreguardtest_profile()
	p.Groups = []model.Group{
		{ID: "ks", Name: "safe", Type: model.GroupType("selector"), Members: []string{"v1"}, KillSwitch: true},
		{ID: "outer", Name: "outer", Type: model.GroupType("urltest"), Members: []string{"ks", "w1"}},
		{ID: "ksmix", Name: "safe mix", Type: model.GroupType("urltest"), Members: []string{"v1", "w1"}, KillSwitch: true},
	}
	p.RoutingLists, p.Rules, p.DNS = lists, rules, nil
	return p
}

// F1: a list whose kill switch comes from a candidate or a nested group the core carried stays
// fail-closed in the form, never on a kernel exit without its kill switch; a kill switch the form
// keeps (a kill-switched group with a kernel member) leaves the list as it is.
func TestCoreFreeProfileKeepsKillSwitchedListsFailClosed(t *testing.T) {
	cidr := []string{"198.18.60.0/24"}
	src := coreguardtest_ks([]model.RoutingList{
		{ID: "cand", Name: "Candidates", Manual: cidr, Outbound: "ks", Candidates: []string{"ks", "w1"}, Enabled: true},
		{ID: "nested", Name: "Nested", Manual: cidr, Outbound: "outer", Enabled: true},
		{ID: "candonly", Name: "Kernel exit, kill-switched candidate", Manual: cidr, Outbound: "w1", Candidates: []string{"ks"}, Enabled: true},
		{ID: "kept", Name: "Kept", Manual: cidr, Outbound: "ksmix", Enabled: true},
		{ID: "plain", Name: "Plain", Manual: cidr, Outbound: "w1", Enabled: true},
	}, []model.Rule{
		{ID: "rnested", IPCIDR: cidr, Outbound: "outer"},
		{ID: "rkept", IPCIDR: cidr, Outbound: "ksmix"},
	})
	p, _, moved, err := coreFreeProfile(src, *config.Default(), coreguardtest_required, false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"cand": model.OutboundBlock, "nested": model.OutboundBlock,
		"candonly": model.OutboundBlock, "kept": "ksmix", "plain": "w1"}
	for i, rl := range p.RoutingLists {
		if !rl.Enabled || rl.Outbound != want[rl.ID] {
			t.Errorf("list %s: enabled %v outbound %q, want %q", rl.ID, rl.Enabled, rl.Outbound, want[rl.ID])
		}
		if model.ListKillSwitch(&src, src.RoutingLists[i]) && rl.Outbound != model.OutboundBlock && !model.ListKillSwitch(&p, rl) {
			t.Errorf("list %s lost its kill switch on a kernel exit", rl.ID)
		}
	}
	for _, r := range p.Rules {
		if r.ID == "rnested" && r.Outbound != model.OutboundBlock {
			t.Errorf("a rule under a nested kill switch is %q, want block", r.Outbound)
		}
		if r.ID == "rkept" && r.Outbound != "ksmix" {
			t.Errorf("a rule whose kill switch the form keeps changed to %q", r.Outbound)
		}
	}
	if g := p.GroupByID("outer"); g == nil || !reflect.DeepEqual(g.Members, []string{"w1"}) {
		t.Fatalf("outer = %+v", g)
	}
	if text := strings.Join(moved, "; "); !strings.Contains(text, `list "Nested" is blocked (kill switch)`) {
		t.Fatalf("moved = %q", text)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("the form does not validate: %v", err)
	}
}

// F2: names of kill-switched destinations are never handed to the router's plain resolver: the form
// is refused (the committed configuration stays, fail closed).
func TestCoreFreeProfileRefusesKillSwitchedNames(t *testing.T) {
	refusal := func(t *testing.T, src model.Profile) (coreFreeRefusal, error) {
		t.Helper()
		form, _, _, err := coreFreeProfile(src, *config.Default(), coreguardtest_required, false)
		if err != nil {
			t.Fatalf("coreFreeProfile: %v", err)
		}
		return coreFreeRefusals(src, form, nil)
	}
	// Names the resolver can refuse: refused, the form engages.
	src := coreguardtest_ks([]model.RoutingList{
		{ID: "bank", Name: "Bank", Manual: []string{"bank.example", "198.18.50.0/24", "*.pay.example"}, Outbound: "outer", Enabled: true},
		{ID: "feed", Name: "Feed", DomainCache: []string{"feed.example"}, Outbound: "ks", Enabled: true},
	}, []model.Rule{{ID: "r", DomainSuffix: []string{"rule.example"}, Outbound: "ks"}})
	r, err := refusal(t, src)
	if err != nil {
		t.Fatalf("refusable names were refused as a form: %v", err)
	}
	sort.Strings(r.Names)
	if want := []string{"*.pay.example", "bank.example", "feed.example", "rule.example"}; !reflect.DeepEqual(r.Names, want) || r.All {
		t.Fatalf("names = %v all %v, want %v", r.Names, r.All, want)
	}
	if got := pbr.RefusableNames(r.Names); !reflect.DeepEqual(got, []string{"bank.example", "feed.example", "pay.example", "rule.example"}) {
		t.Fatalf("refusable = %v", got)
	}
	if len(r.Moved) != 3 {
		t.Fatalf("moved = %v", r.Moved)
	}

	// What dnsmasq cannot be told to refuse keeps the committed configuration.
	cases := map[string]model.Profile{
		"remote list": coreguardtest_ks([]model.RoutingList{
			{ID: "bank", Name: "Bank", Source: "https://example.com/bank.srs", Outbound: "ks", Enabled: true}}, nil),
		"rule geosite": coreguardtest_ks(nil, []model.Rule{{ID: "r", GeoSite: []string{"bank"}, Outbound: "ks"}}),
		"single label": coreguardtest_ks([]model.RoutingList{
			{ID: "bank", Name: "Bank", Manual: []string{"intranet"}, Outbound: "ks", Enabled: true}}, nil),
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := refusal(t, src); err == nil || !strings.Contains(err.Error(), "fail closed") {
				t.Fatalf("err = %v, want a fail-closed refusal", err)
			}
		})
	}

	// Names on a list without a kill switch are fine: they take the router's route.
	ok := coreguardtest_ks([]model.RoutingList{
		{ID: "github", Name: "GitHub", Manual: []string{"github.com"}, Outbound: "v1", Enabled: true}}, nil)
	if r, err := refusal(t, ok); err != nil || !r.empty() {
		t.Fatalf("a list without a kill switch: %+v, %v", r, err)
	}
}

// Review F2, DNS half: a DNS server reached through a kill-switched tunnel the form drops has its
// queries refused, never answered by the router's ordinary upstreams.
func TestCoreFreeProfileRefusesTheQueriesOfAKillSwitchedResolver(t *testing.T) {
	refusal := func(t *testing.T, src model.Profile) (coreFreeRefusal, error) {
		t.Helper()
		form, _, _, err := coreFreeProfile(src, *config.Default(), coreguardtest_required, false)
		if err != nil {
			t.Fatalf("coreFreeProfile: %v", err)
		}
		return coreFreeRefusals(src, form, nil)
	}
	dns := func(serve bool, final string, rules ...model.DNSRule) model.Profile {
		p := coreguardtest_ks([]model.RoutingList{
			{ID: "bank", Name: "Bank", Manual: []string{"bank.example", "10.0.0.0/8"}, Outbound: "w1", Enabled: true},
			{ID: "remote", Name: "Remote", Source: "https://example.com/r.srs", Outbound: "w1", Enabled: true},
		}, nil)
		p.DNS = &model.DNSSettings{Enabled: true, ServeClients: serve, Final: final, Servers: []model.DNSServer{
			{Tag: "plain", Type: "udp", Server: "9.9.9.9", Enabled: true},
			{Tag: "tunnelled", Type: "udp", Server: "10.8.0.1", Detour: "ks", Enabled: true},
		}, Rules: rules}
		return p
	}
	// The default server: every query is refused.
	r, err := refusal(t, dns(true, "tunnelled"))
	if err != nil || !r.All {
		t.Fatalf("default through a kill switch: %+v, %v", r, err)
	}
	// A server for some names: those names.
	r, err = refusal(t, dns(true, "plain", model.DNSRule{ID: "d", Domain: []string{"x.example"}, RuleSets: []string{"bank"}, Server: "tunnelled"}))
	sort.Strings(r.Names)
	if err != nil || r.All || !reflect.DeepEqual(r.Names, []string{"bank.example", "x.example"}) {
		t.Fatalf("a rule's server through a kill switch: %+v, %v", r, err)
	}
	// A rule matching by query type only sends it every name.
	if r, err = refusal(t, dns(true, "plain", model.DNSRule{ID: "d", QueryType: []string{"HTTPS"}, Server: "tunnelled"})); err != nil || !r.All {
		t.Fatalf("a query-type rule: %+v, %v", r, err)
	}
	// A remote rule-set or geosite cannot be refused.
	for _, rule := range []model.DNSRule{
		{ID: "d", RuleSets: []string{"remote"}, Server: "tunnelled"},
		{ID: "d", GeoSite: []string{"bank"}, Server: "tunnelled"},
	} {
		if _, err := refusal(t, dns(true, "plain", rule)); err == nil || !strings.Contains(err.Error(), "fail closed") {
			t.Fatalf("rule %+v: err = %v", rule, err)
		}
	}
	// A plane that did not serve the LAN answered only the core: nothing to refuse.
	if r, err := refusal(t, dns(false, "tunnelled")); err != nil || !r.empty() {
		t.Fatalf("not serving clients: %+v, %v", r, err)
	}
}

// F3: a reinstalled core whose restore fails is not retried every tick.
func TestCoreGuardAbsentLiftHonoursTheRetryAfterAFailure(t *testing.T) {
	env := coreguardtest_server(t)
	s := env.s
	ctx := context.Background()
	env.set(coreObservation{Present: false})
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() == nil {
		t.Fatal("not engaged")
	}
	env.set(coreObservation{Present: true})
	env.fake.coreErr = errors.New("sing-box: exec format error")
	s.coreGuardTick(ctx) // the binary is back: tried at once, and fails
	if s.coreGuardRecordNow() == nil {
		t.Fatal("a failed restore dropped the guard")
	}
	env.fake.reset()
	s.coreGuardTick(ctx)
	if calls := env.fake.snapshot(); len(calls) != 0 {
		t.Fatalf("a failed restore was retried at the next tick: %v", calls)
	}
	s.coreGuard.mu.Lock()
	s.coreGuard.nextLift = time.Time{}
	s.coreGuard.mu.Unlock()
	env.fake.coreErr = nil
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() != nil {
		t.Fatal("the restore did not run once its wait was over")
	}
}

// F4: the record replacing the committed revision with a copy of the same Apply (the engine check's
// build stamp) keeps the guard; another Apply does not.
func TestCoreGuardMatchesTheCommittedRevisionByIdentity(t *testing.T) {
	env := coreguardtest_server(t)
	s := env.s
	env.set(coreObservation{Present: false})
	s.coreGuardTick(context.Background())
	g := s.coreGuardRecordNow()
	if g == nil {
		t.Fatal("not engaged")
	}
	s.applyState.mu.Lock()
	rec := s.stateLocked()
	stamped := *rec.Committed
	stamped.Build = "another-build"
	rec.Committed = &stamped
	s.applyState.mu.Unlock()
	if s.coreGuardRecordNow() == nil || s.appliedBaseline() != g.Form || s.supervisedBaseline() != g.Form {
		t.Fatal("a stamped copy of the committed revision dropped the guard")
	}
	env.set(coreObservation{Present: true})
	s.coreGuardTick(context.Background())
	if s.coreGuardRecordNow() != nil || s.appliedBaseline() != s.committedRevision() {
		t.Fatal("lifting after the stamp did not put the committed revision back")
	}
}

// F5: list feed updates are held while the guard runs the form.
func TestCoreGuardHoldsFeedUpdates(t *testing.T) {
	env := coreguardtest_server(t)
	s := env.s
	env.set(coreObservation{Present: false})
	s.coreGuardTick(context.Background())
	if s.coreGuardRecordNow() == nil {
		t.Fatal("not engaged")
	}
	if got := s.feedBusy(); got != feedHoldCoreGuard {
		t.Fatalf("feedBusy = %q", got)
	}
	env.fake.reset()
	res := s.feedApplyJudged(context.Background(), []string{"github"}, nil, true)
	if res.Held["github"] != feedHoldCoreGuard || len(env.fake.snapshot()) != 0 {
		t.Fatalf("a manual feed update ran over the form: %+v %v", res, env.fake.snapshot())
	}
}

// coreguardtest_failingMove makes the form's execution fail after it changed the router (its kernel
// postcheck fails the first `fails` times) and the core refuse to start (the binary is gone), the
// review F6 setting: the restore of the committed revision then fails at its core step.
func coreguardtest_failingMove(env *coreguardtest_env, fails int) {
	ops := env.fake.ops()
	core, check := ops.core, ops.kernelPostcheck
	var mu sync.Mutex
	ops.core = func(ctx context.Context, a executionCoreArtifactV1) error {
		if a.Action == ExecutionEnsurePresent {
			env.fake.record("core:" + string(a.Action))
			return errors.New("sing-box: no such file or directory")
		}
		return core(ctx, a)
	}
	ops.kernelPostcheck = func(ctx context.Context, k executionKernelArtifactV1) error {
		mu.Lock()
		defer mu.Unlock()
		if fails > 0 {
			fails--
			env.fake.record("kernelPostcheck")
			return errors.New("the plane did not take")
		}
		return check(ctx, k)
	}
	env.s.execOps = &ops
}

// F6: the restore of the committed revision fails at its core step; the form is tried once more, and
// goes in.
func TestCoreGuardFailedMoveRetriesTheForm(t *testing.T) {
	env := coreguardtest_server(t)
	coreguardtest_failingMove(env, 1)
	env.set(coreObservation{Present: false})
	env.s.coreGuardTick(context.Background())
	if env.s.coreGuardRecordNow() == nil {
		t.Fatalf("the form's second attempt did not engage the guard: %v", env.fake.snapshot())
	}
	if v := env.s.coreGuardStateView(); v == nil || v.Error != "" {
		t.Fatalf("state = %+v", v)
	}
}

// F6: the form fails twice with the binary gone: the committed revision is put back without its core,
// so the record and the installed planes agree (no "neither" state); once the binary is back the guard
// converges the committed revision with its core.
func TestCoreGuardFailedMoveFallsBackToTheCommittedPlaneWithoutItsCore(t *testing.T) {
	env := coreguardtest_server(t)
	s := env.s
	ctx := context.Background()
	coreguardtest_failingMove(env, 2)
	env.set(coreObservation{Present: false})
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() != nil {
		t.Fatal("a form that failed twice engaged the guard")
	}
	calls := env.fake.snapshot()
	tail := calls[len(calls)-3:]
	if want := []string{"kernel:ensure_present", "core:ensure_absent", "kernelPostcheck"}; !reflect.DeepEqual(tail, want) {
		t.Fatalf("the last execution was not the committed plane without its core: %v", calls)
	}
	if s.kernelPlaneObserved() != kernelPlanePresent {
		t.Fatalf("kernel plane = %v, want present (the committed one)", s.kernelPlaneObserved())
	}
	if v := s.coreGuardStateView(); v == nil || !strings.Contains(v.Error, "and again") {
		t.Fatalf("state = %+v", v)
	}
	// The binary back: the committed revision converges with its core.
	env.fake.reset()
	env.set(coreObservation{Present: true})
	s.coreGuardTick(ctx)
	if !routingtest_has(env.fake.snapshot(), "core:ensure_present") {
		t.Fatalf("the committed revision was not converged with its core: %v", env.fake.snapshot())
	}
	env.fake.reset()
	s.coreGuardTick(ctx)
	if routingtest_has(env.fake.snapshot(), "core:ensure_present") {
		t.Fatal("the coreless fallback converged twice")
	}
}

// The lists and rules the form blocks because of a kill switch are named for the KeeneticOS backstop;
// a list blocked by the operator, or one that takes the router's route, is not.
func TestCoreFreeKillSwitchBlocksNameTheBlockedLists(t *testing.T) {
	cidr := []string{"198.18.60.0/24"}
	src := coreguardtest_ks([]model.RoutingList{
		{ID: "bank", Name: "Bank", Manual: cidr, Outbound: "ks", Enabled: true},
		{ID: "ads", Name: "Ads", Manual: cidr, Outbound: model.OutboundBlock, Enabled: true},
		{ID: "github", Name: "GitHub", Manual: cidr, Outbound: "v1", Enabled: true},
	}, []model.Rule{{ID: "r", IPCIDR: cidr, Outbound: "ks"}})
	form, _, _, err := coreFreeProfile(src, *config.Default(), coreguardtest_required, false)
	if err != nil {
		t.Fatal(err)
	}
	got := killSwitchBlocks(src, form)
	want := map[string]bool{pbr.ZoneFromList + ":bank": true, pbr.ZoneFromRule + ":r": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("kill switch blocks = %v, want %v", got, want)
	}
}

// Gap B: on OpenWrt only the fast mode has a form without sing-box; another mode keeps the committed
// configuration with a reason naming the mode and the remedy, before anything is probed.
func TestCoreGuardOpenWrtModesOtherThanFastSayWhy(t *testing.T) {
	s, _ := applytest_server(t)
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	for mode, want := range map[string]string{
		"hybrid": "hybrid routing mode sing-box's TUN carries the lists' names",
		"tun":    "tun routing mode every LAN flow goes through sing-box's TUN",
		"mixed":  `"mixed" routing mode the LAN reaches the tunnels through sing-box's own proxy`,
	} {
		cfg := s.config()
		cfg.RoutingMode = mode
		committed := &appliedRevision{Rev: "c", At: 1, Desired: &appliedDesired{Profile: coreguardtest_profile(), Config: cfg}}
		_, err := s.buildCoreGuardForm(context.Background(), committed)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "switch the routing mode to fast") {
			t.Errorf("%s: err = %v", mode, err)
		}
	}
	cfg := s.config()
	cfg.RoutingMode = "fast"
	if why := openwrtModeWithoutForm(platform.OpenWrt, cfg); why != "" {
		t.Fatalf("fast: %q", why)
	}
	cfg.RoutingMode = "hybrid"
	if why := openwrtModeWithoutForm(platform.Keenetic, cfg); why != "" {
		t.Fatalf("KeeneticOS: %q", why)
	}
}

// dnsWithoutCoreProfile is a fast-mode plane whose default resolver goes through a connection only
// sing-box carries, with an encrypted one beside it that goes straight out, under leak protection.
func dnsWithoutCoreProfile() model.Profile {
	return model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "v1", Name: "NL vless", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "198.51.100.1", Port: 443, Enabled: true,
				Params: map[string]any{"uuid": "11111111-2222-3333-4444-555555555555"}},
			{ID: "w1", Name: "wg0", Engine: model.EngineExternal, Protocol: model.ProtoWireGuard, Owner: model.OwnerExternal, Enabled: true,
				Params: map[string]any{"interface": "lo"}},
		},
		RoutingLists: []model.RoutingList{{ID: "wg", Name: "Tunnel", Manual: []string{"192.0.2.0/24"}, Outbound: "w1", Enabled: true}},
		DNS: &model.DNSSettings{Enabled: true, ServeClients: true, LeakProof: true, Final: "far",
			Servers: []model.DNSServer{
				{Tag: "local", Type: "local", Enabled: true},
				{Tag: "near", Type: "https", Server: "1.1.1.1", Detour: model.OutboundDirect, Enabled: true},
				{Tag: "far", Type: "https", Server: "1.0.0.1", Detour: "v1", Enabled: true},
			}},
	}
}

// Without sing-box WayHop's own resolver goes on answering the home, encrypted. On OpenWrt the form
// counted every encrypted server as sing-box's, fell to the router's plain resolver, and leak protection
// refused that: a router whose sing-box a firmware update had removed could not switch routing on.
func TestCoreGuardKeepsEncryptedDNSOnOpenWrt(t *testing.T) {
	fixture := func(p model.Profile) openwrtCoreFreeFixture {
		return openwrtCoreFreeTestFixture(t, func(_ *config.Config, profile *model.Profile) {
			profile.RoutingLists = profile.RoutingLists[:1] // the kernel list; the remote one needs a copy on flash
			profile.Endpoints = append(profile.Endpoints, p.Endpoints[0])
			profile.DNS = p.DNS
		})
	}
	src := dnsWithoutCoreProfile()
	f := fixture(src)
	if !f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
		t.Fatal("fixture: the committed configuration must need the core")
	}
	form, _, moved, err := coreFreeProfile(f.desired.Profile, f.desired.Config, coreguardtest_required, nativeResolverHere(platform.OpenWrt, f.desired.Config))
	if err != nil {
		t.Fatal(err)
	}
	if err := form.Validate(); err != nil {
		t.Fatalf("the form is not a valid configuration: %v", err)
	}
	if text := strings.Join(moved, "; "); !strings.Contains(text, `("far") are replaced by WayHop's own resolver`) {
		t.Fatalf("moved = %s", text)
	}
	bare := src
	bare.Endpoints, bare.DNS = []model.Endpoint{*form.EndpointByID("v1")}, form.DNS
	g := fixture(bare)
	if g.server.datapathRequiresCore(g.desired.Config, g.desired.Profile) {
		t.Fatal("the form still needs the core")
	}
	if m := g.materialize(t); m.Core.Action != ExecutionEnsureAbsent {
		t.Fatalf("core action of the form = %v", m.Core.Action)
	}
	// WayHop's own resolver asks the server the form kept: the record's Desired is the committed one, whose
	// default went with the core, and read from it the resolver did not run and nothing answered the home.
	f.server.recordApplied(true, &appliedRevision{Rev: "c", At: 1, Desired: &appliedDesired{Profile: f.desired.Profile, Config: f.desired.Config},
		Materialization: g.materialize(t)})
	if _, _, _, ok := f.server.nativeResolverWantedFor(nil, false); ok {
		t.Fatal("fixture: the committed plane's default needs the core")
	}
	f.server.committedRevision().form = &form
	dns, _, _, ok := f.server.nativeResolverWantedFor(nil, false)
	if !ok || len(dns.Upstreams) == 0 || dns.Upstreams[len(dns.Upstreams)-1].Tag != "near" {
		t.Fatalf("the resolver of the form: wanted %v, %+v", ok, dns.Upstreams)
	}
	// The guard asks for that form. The test host is no router, so the build itself ends at the kernel plane.
	s, _ := applytest_server(t)
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.cfg.RoutingMode = "fast"
	committed := &appliedRevision{Rev: "c", At: 1, Desired: &appliedDesired{Profile: src, Config: s.config()},
		Materialization: *applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)}
	if _, err := s.buildCoreGuardForm(context.Background(), committed); err == nil || strings.Contains(err.Error(), "leak protection") {
		t.Fatalf("build: %v", err)
	}
}

func TestCoreFreeDNSDefault(t *testing.T) {
	dns := func(change func(*model.Profile), native bool) *model.DNSSettings {
		t.Helper()
		src := dnsWithoutCoreProfile()
		if change != nil {
			change(&src)
		}
		p, _, _, err := coreFreeProfile(src, *config.Default(), coreguardtest_required, native)
		if err != nil {
			t.Fatal(err)
		}
		return p.DNS
	}
	if d := dns(nil, true); d.Final != "near" || !d.ServeClients {
		t.Errorf("the default went with its connection: final %q, serves %v; want the encrypted one left", d.Final, d.ServeClients)
	}
	if d := dns(func(p *model.Profile) { p.DNS.Final = "near" }, true); d.Final != "near" || !d.ServeClients {
		t.Errorf("a default that stays: final %q, serves %v", d.Final, d.ServeClients)
	}
	if d := dns(nil, false); d.Final != "" || d.ServeClients {
		t.Errorf("without WayHop's own resolver: final %q, serves %v", d.Final, d.ServeClients)
	}
	// Reached through a kill-switched connection: its queries are refused, never asked another way.
	if d := dns(func(p *model.Profile) {
		p.Groups = []model.Group{{ID: "ks", Name: "safe", Type: "selector", Members: []string{"v1"}, KillSwitch: true}}
		p.DNS.Servers[2].Detour = "ks"
	}, true); d.Final != "" || d.ServeClients {
		t.Errorf("kill-switched default: final %q, serves %v; want no other server asked", d.Final, d.ServeClients)
	}
}
