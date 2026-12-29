package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/routehint"
	"wayhop/internal/underlay"
)

// Regressions of the 14.12 review of the stage 3-4 code (findings F1-F7).

// F1: a channel route outlived its controller (path back to direct, tunnel deleted, mwan3 taking
// over, WayHop stopping). The reconcile sweep removes every proto-77 route no WAN tunnel claims.
func TestWANSweepRemovesUnclaimedRoutes(t *testing.T) {
	f := &fakeWANRouter{}
	o := wanTestServer(t, f)
	ctx := context.Background()
	if err := o.Carry(ctx, "wan:wwan"); err != nil {
		t.Fatal(err)
	}
	p := o.s.store.Profile()
	keep := wanKeep(&p, map[string]underlay.Config{"t1": {ID: "t1"}})
	if !keep["203.0.113.9"] {
		t.Fatalf("keep = %v: the running tunnel's server must be kept", keep)
	}
	o.s.sweepWANRoutes(ctx, keep)
	if f.ours() == "" {
		t.Fatal("the sweep removed a route a running tunnel claims")
	}
	o.s.sweepWANRoutes(ctx, wanKeep(&p, nil))
	if f.ours() != "" {
		t.Fatalf("the route of a tunnel no controller runs for is still there: dev %s; %q", f.ours(), f.cmds)
	}
}

// F2: two tunnels to one server pinned to channels would share one host route and undo each other.
func TestWANTwoTunnelsOneServerRefused(t *testing.T) {
	f := &fakeWANRouter{}
	o := wanTestServer(t, f)
	t2 := model.Endpoint{ID: "t2", Name: "Tunnel 2", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG,
		Server: "203.0.113.9", Port: 443, Enabled: true,
		Params:  map[string]any{"private_key": "x", "peer_public_key": "y", "local_address": "10.9.0.2/24"},
		Carrier: &model.Carrier{Paths: []string{"wan:wwan"}}}
	if msg := o.s.underlayCarrierProblem(t2); !strings.Contains(msg, "one route per server") {
		t.Fatalf("the save of a second channel-pinned tunnel to the same server is not refused: %q", msg)
	}
	p := o.s.store.Profile()
	p.Endpoints = append(p.Endpoints, t2)
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "one route per server") {
		t.Fatalf("Validate accepts it: %v", err)
	}
	t2.Carrier = nil // the same server without a channel is fine
	if msg := o.s.underlayCarrierProblem(t2); msg != "" {
		t.Fatalf("a tunnel without a carrier is refused: %q", msg)
	}
}

// F4: a reverse proxy asking for Basic auth makes the browser send that header with every request;
// the session must still be honoured.
func TestBasicAuthorizationKeepsTheSession(t *testing.T) {
	_, h, _ := authTestServer(t)
	cookie, _ := setupAuth(t, h, false, nil)
	r := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	r.Host, r.RemoteAddr = "localhost", "192.0.2.20:4242"
	r.AddCookie(cookie)
	r.Header.Set("Authorization", "Basic dXNlcjpwYXNzd29yZA==")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("session + Basic header on GET /api/state = %d %s", w.Code, w.Body.String())
	}
}

// F6: a TCP flow redirected to the proxy core (reply source is the router, mark 0) never went
// direct and must not become a hint.
func TestRouteHintSkipsRedirectedFlows(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&b, "ipv4     2 tcp      6 300 ESTABLISHED src=192.168.50.10 dst=203.0.113.50 sport=%d dport=443 packets=5 bytes=600 src=192.168.50.1 dst=192.168.50.10 sport=7892 dport=%d packets=3 bytes=200 [ASSURED] mark=0 zone=0 use=2\n", 50001+i, 50001+i)
	}
	// One genuinely direct flow that hangs is still seen.
	b.WriteString("ipv4     2 tcp      6 300 SYN_SENT src=192.168.50.10 dst=203.0.113.60 sport=50100 dport=443 packets=2 bytes=120 [UNREPLIED] src=203.0.113.60 dst=100.64.1.2 sport=443 dport=50100 packets=0 bytes=0 mark=0 zone=0 use=2\n")
	// And a line the tracker has no use for (UDP) is not parsed into a flow at all.
	b.WriteString("ipv4     2 udp      17 30 src=192.168.50.10 dst=203.0.113.70 sport=5000 dport=443 packets=1 bytes=100 src=203.0.113.70 dst=100.64.1.2 sport=443 dport=5000 packets=1 bytes=100 mark=0 zone=0 use=2\n")
	flows := routeHintFlows(b.String())
	if len(flows) != 1 || flows[0].Dst.String() != "203.0.113.60" {
		t.Fatalf("flows = %+v; want only the direct one", flows)
	}
	tr := routehint.NewTracker()
	now := time.Now()
	tr.Observe(now, flows, routeHintPublic)
	tr.Observe(now.Add(15*time.Second), routeHintFlows(b.String()), routeHintPublic)
	for _, c := range tr.Candidates(now.Add(15*time.Second), routehint.NewNames()) {
		for _, a := range c.Addrs {
			if a.String() == "203.0.113.50" {
				t.Fatalf("a flow redirected to the core became a hint: %+v", c)
			}
		}
	}
}

// F7: with "off" in the body the key went unchecked into config.json.
func TestRouteHintIgnoreChecksTheKeyWithOff(t *testing.T) {
	s, _, _ := authTestServer(t)
	for _, key := range []string{strings.Repeat("a", 1<<20) + " <not a site>", strings.Repeat("a", 250) + ".com"} {
		w := httptest.NewRecorder()
		s.handleRouteHintIgnore(w, httptest.NewRequest(http.MethodPost, "/api/routehints/ignore",
			strings.NewReader(`{"off":false,"key":"`+key+`"}`)))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("key of %d bytes with off: %d %s", len(key), w.Code, w.Body.String())
		}
	}
	if c := s.config(); c.RouteHints != nil && len(c.RouteHints.Ignore) > 0 {
		t.Fatalf("stored: %d keys", len(c.RouteHints.Ignore))
	}
}

// F3: a backup restored after the first subscription was deleted (the next one promoted, keeping its
// ID) must not add a second subscription with that ID.
func TestRestoreHWIDOntoPromotedPrimary(t *testing.T) {
	s, _, _ := authTestServer(t)
	s.cfgMu.Lock()
	s.cfg.Subscription = config.Subscription{ID: "sub-aaaaaa", Name: "B", URL: "https://b.example.net/x", HWID: "0123456789abcdef"}
	mode, gw := s.cfg.RoutingMode, s.cfg.Gateway
	s.cfgMu.Unlock()
	if err := s.restoreConfig(mode, gw, "", "", []backupSubHWID{{ID: "sub-aaaaaa", Name: "B", HWID: "fedcba9876543210"}}, backupSwitches{}); err != nil {
		t.Fatal(err)
	}
	c := s.config()
	if n := len(c.SubList()); n != 1 || c.Subscription.HWID != "0123456789abcdef" {
		t.Fatalf("subscriptions %d, first HWID %q", n, c.Subscription.HWID)
	}
}
