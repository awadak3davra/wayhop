package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// proxyOnlyServer is an OpenWrt router on which nobody chose a routing mode, with one list through a
// connection. nftset says whether its dnsmasq fills the kernel's sets.
func proxyOnlyServer(t *testing.T, nftset bool) *Server {
	t.Helper()
	s := bindTestServer(t, feedProfile(), "")
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.cfg.RoutingMode, s.cfg.Gateway, s.cfg.Demo = "", false, false
	old, says := fastDNSVersion, "Compile time options: no-nftset"
	t.Cleanup(func() { fastDNSVersion = old })
	if nftset {
		says = "Compile time options: IPv6 nftset auth"
	}
	fastDNSVersion = func(context.Context) (string, error) { return says, nil }
	s.fastDNS.nftset = 0
	return s
}

func proxyOnlyProfile(outbound string) *model.Profile {
	return &model.Profile{RoutingLists: []model.RoutingList{{ID: "l", Name: "Sites", Enabled: true, Outbound: outbound}}}
}

// Review said "ready" over lists that no device would follow, and only the Dashboard said so afterwards.
func TestReviewSaysThatDevicesGoDirect(t *testing.T) {
	s := proxyOnlyServer(t, true)
	got := s.proxyOnlyReview(s.config(), proxyOnlyProfile("vpn"))
	if len(got) != 1 || got[0].Fix == nil || got[0].Fix.Action != "set_routing_mode" || got[0].Fix.ID != "fast" || got[0].Blocks != platform.BlocksNothing {
		t.Fatalf("finding = %+v", got)
	}
	f := foldFindings(got, func(string) bool { return false })
	if len(f) != 1 || f[0].Fix == nil || f[0].Remedy == "" || f[0].AckRequired || planVerdict(f) != VerdictWarning {
		t.Fatalf("folded = %+v", f)
	}
	if v := s.routingSwitchView(); !v.ProxyOnly || !v.ModeUnset || v.SuggestMode != "fast" {
		t.Fatalf("view = %+v", v)
	}

	// Nothing leads through a connection: nothing to say.
	for name, p := range map[string]*model.Profile{
		"empty":        {},
		"direct":       proxyOnlyProfile("direct"),
		"block":        proxyOnlyProfile("block"),
		"no exit":      proxyOnlyProfile(""),
		"switched off": {RoutingLists: []model.RoutingList{{ID: "l", Outbound: "vpn"}}, Rules: []model.Rule{{ID: "r", Outbound: "vpn", Disabled: true}}},
	} {
		if got := s.proxyOnlyReview(s.config(), p); got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := s.proxyOnlyReview(s.config(), &model.Profile{Rules: []model.Rule{{ID: "r", Outbound: "vpn"}}}); len(got) != 1 {
		t.Errorf("a rule leads out too: %+v", got)
	}

	// A mode somebody chose, another router, the demo.
	for name, set := range map[string]func(c *config.Config){
		"mixed chosen": func(c *config.Config) { c.RoutingMode = "mixed" },
		"fast":         func(c *config.Config) { c.RoutingMode = "fast" },
		"gateway":      func(c *config.Config) { c.Gateway = true },
		"demo":         func(c *config.Config) { c.Demo = true },
	} {
		cfg := s.config()
		set(&cfg)
		if got := s.proxyOnlyReview(cfg, proxyOnlyProfile("vpn")); got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	s.cfg.RoutingMode = "mixed"
	if v := s.routingSwitchView(); !v.ProxyOnly || v.ModeUnset {
		t.Errorf("mixed chosen: view = %+v", v)
	}
}

// hybrid needs sing-box, so without it the button would only be refused.
func TestReviewDoesNotOfferAModeTheRouterCannotTake(t *testing.T) {
	s := proxyOnlyServer(t, false)
	if s.singbox != nil && s.singbox.Available() {
		t.Fatal("this test is about a router without sing-box")
	}
	got := s.proxyOnlyReview(s.config(), proxyOnlyProfile("vpn"))
	if len(got) != 1 || got[0].Fix != nil {
		t.Fatalf("finding = %+v", got)
	}
	if f := foldFindings(got, func(string) bool { return false }); !strings.Contains(f[0].Remedy, "Install sing-box") {
		t.Fatalf("remedy = %q", f[0].Remedy)
	}
}

// Saved and never applied is "changes pending". The header said "not verified", as if something of
// WayHop's ran that it cannot account for.
func TestStateBeforeTheFirstApply(t *testing.T) {
	s := proxyOnlyServer(t, true)
	life := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleState(w, httptest.NewRequest(http.MethodGet, "/api/state", nil))
		var got struct {
			Lifecycle struct{ State string } `json:"lifecycle"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("%v in %s", err, w.Body.String())
		}
		return got.Lifecycle.State
	}
	if got := life(); got != "saved_not_applied" {
		t.Fatalf("before the first Apply: %q", got)
	}
	s.publishRoutingOff(&routingOffRecord{By: "test"}, false)
	if got := life(); got != "unverified" {
		t.Fatalf("switched off: %q", got)
	}
}

// Clearing the mode on a router whose lists worked brought two notes about the same thing.
func TestReviewSaysOnceThatDevicesGoDirect(t *testing.T) {
	s := proxyOnlyServer(t, true)
	was := s.config()
	was.RoutingMode = "hybrid"
	desired := DesiredSnapshot{Config: s.config(), Profile: *proxyOnlyProfile("vpn")}
	about := func() (ids []string, fix *FindingFix) {
		for _, f := range s.rawFindings(context.Background(), desired, platform.CapabilitySet{}) {
			if f.ID == findingProxyOnly || f.ID == findingHomeLeftOut {
				ids, fix = append(ids, f.ID), f.Fix
			}
		}
		return ids, fix
	}
	if ids, fix := about(); len(ids) != 1 || ids[0] != findingProxyOnly || fix == nil {
		t.Fatalf("never applied: %v, fix %+v", ids, fix)
	}
	s.applyState.rec = applyStateRecord{Committed: &appliedRevision{Rev: "r1", Desired: &appliedDesired{Config: was, Profile: desired.Profile}}}
	s.applyState.loaded = true
	if ids, fix := about(); len(ids) != 1 || ids[0] != findingHomeLeftOut || fix == nil || fix.ID != "fast" {
		t.Fatalf("after hybrid: %v, fix %+v", ids, fix)
	}
}
