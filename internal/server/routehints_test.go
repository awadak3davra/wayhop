package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/netdiag"
)

// A SYN that got no answer is read as a hung flow to its address, with the state the tracker needs.
func TestRouteHintFlowsReadConntrack(t *testing.T) {
	table := "ipv4     2 tcp      6 110 SYN_SENT src=192.168.2.10 dst=203.0.113.9 sport=50000 dport=443 packets=2 bytes=120 [UNREPLIED] src=203.0.113.9 dst=192.168.1.90 sport=443 dport=50000 packets=0 bytes=0 mark=0 zone=0 use=2\n"
	f := routeHintFlows(table)
	if len(f) != 1 || f[0].State != "SYN_SENT" || f[0].Dst != netip.MustParseAddr("203.0.113.9") || f[0].Dport != 443 || !f[0].TCP || f[0].Mark != 0 {
		t.Fatalf("flows = %+v", f)
	}
	for _, a := range []string{"10.0.0.1", "192.168.50.1", "100.70.1.1", "fe80::1"} {
		if routeHintPublic(netip.MustParseAddr(a)) {
			t.Errorf("%s counted as a site", a)
		}
	}
}

// routeHintSeed makes name's address hang three times, as two reads of the table would see it.
func routeHintSeed(s *Server, name, addr string) {
	h := s.hints()
	a := netip.MustParseAddr(addr)
	h.names.Note(name, []netip.Addr{a}, time.Now())
	table := ""
	for i := 0; i < 3; i++ {
		table += fmt.Sprintf("ipv4 2 tcp 6 110 SYN_SENT src=192.168.2.10 dst=%s sport=%d dport=443 packets=2 bytes=120 [UNREPLIED] src=%s dst=192.168.1.90 sport=443 dport=%d packets=0 bytes=0 mark=0 zone=0 use=2\n", addr, 50000+i, addr, 50000+i)
	}
	now := time.Now()
	h.tracker.Observe(now.Add(-30*time.Second), routeHintFlows(table), routeHintPublic)
	h.tracker.Observe(now.Add(-15*time.Second), routeHintFlows(table), routeHintPublic)
}

func routeHintGet(t *testing.T, s *Server) (out struct {
	Hints      []routeHintView `json:"hints"`
	ChecksLeft int             `json:"checks_left"`
	ExitName   string          `json:"exit_name"`
}) {
	t.Helper()
	w := httptest.NewRecorder()
	s.handleRouteHints(w, httptest.NewRequest(http.MethodGet, "/api/routehints", nil))
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	return out
}

func routeHintPost(s *Server, h http.HandlerFunc, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodPost, "/api/routehints/x", strings.NewReader(body)))
	return w
}

// The whole round: a hung site is listed; checking it directly fails and through the exit opens, so
// it is "blocked"; adding it to a list takes it off the hints; another one set aside stays off, across
// a restart of the config; the hour's checks run out.
func TestRouteHintsRound(t *testing.T) {
	s, _ := sharehandlers_server(t)
	if err := s.store.UpsertEndpoint(model.Endpoint{ID: "nl", Name: "NL", Protocol: model.ProtoTrojan, Engine: model.EngineSingBox,
		Server: "nl.example.net", Port: 443, Enabled: true, Params: map[string]any{"password": "x"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertRoutingList(model.RoutingList{ID: "via-nl", Name: "Via NL", Outbound: "nl", Enabled: true, Manual: []string{"listed.example"}}); err != nil {
		t.Fatal(err)
	}
	routeHintSeed(s, "media.example.com", "203.0.113.40")
	routeHintSeed(s, "listed.example", "203.0.113.41")
	routeHintSeed(s, "noise.example.org", "203.0.113.42")
	got := routeHintGet(t, s)
	if len(got.Hints) != 2 || got.ExitName != "NL" {
		t.Fatalf("hints = %+v (exit %q); the listed site must be left out", got.Hints, got.ExitName)
	}

	s.hints().probe = func(_ context.Context, target, tag string) netdiag.Reach {
		return netdiag.Reach{Target: target, Egress: tag, Reachable: tag == "nl", LatencyMs: 120}
	}
	if w := routeHintPost(s, s.handleRouteHintCheck, `{"key":"media.example.com"}`); w.Code != http.StatusOK {
		t.Fatalf("check = %d %s", w.Code, w.Body.String())
	}
	for _, v := range routeHintGet(t, s).Hints {
		if v.Name == "media.example.com" && (v.State != "blocked" || v.ExitName != "NL") {
			t.Fatalf("after the check: %+v", v)
		}
	}

	if w := routeHintPost(s, s.handleRouteHintAdd, `{"key":"media.example.com","list":"via-nl"}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"added":true`) {
		t.Fatalf("add = %d %s", w.Code, w.Body.String())
	}
	if w := routeHintPost(s, s.handleRouteHintAdd, `{"key":"media.example.com","list":"via-nl"}`); !strings.Contains(w.Body.String(), `"added":false`) {
		t.Fatalf("second add = %s", w.Body.String())
	}
	if w := routeHintPost(s, s.handleRouteHintAdd, `{"key":"media.example.com","list":"nope"}`); w.Code != http.StatusNotFound {
		t.Fatalf("unknown list = %d", w.Code)
	}
	if w := routeHintPost(s, s.handleRouteHintAdd, `{"key":"bad name!","list":"via-nl"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad key = %d", w.Code)
	}

	if w := routeHintPost(s, s.handleRouteHintIgnore, `{"key":"noise.example.org"}`); w.Code != http.StatusOK {
		t.Fatalf("ignore = %d %s", w.Code, w.Body.String())
	}
	if h := routeHintGet(t, s).Hints; len(h) != 0 {
		t.Fatalf("left: %+v", h)
	}
	if rh := s.config().RouteHints; rh == nil || len(rh.Ignore) != 1 || rh.Ignore[0] != "noise.example.org" {
		t.Fatalf("saved: %+v", rh)
	}

	for i := 0; i < routeHintProbesPerHour; i++ {
		routeHintPost(s, s.handleRouteHintCheck, fmt.Sprintf(`{"key":"site%d.example"}`, i))
	}
	if w := routeHintPost(s, s.handleRouteHintCheck, `{"key":"one-more.example"}`); w.Code != http.StatusTooManyRequests {
		t.Fatalf("over the budget = %d %s", w.Code, w.Body.String())
	}
}

// Switched off, nothing is counted: the resolver's answers are not kept and the list is empty.
func TestRouteHintsOff(t *testing.T) {
	s, _ := sharehandlers_server(t)
	off := true
	b, _ := json.Marshal(routeHintBody{Off: &off})
	if w := routeHintPost(s, s.handleRouteHintIgnore, string(b)); w.Code != http.StatusOK {
		t.Fatalf("off = %d %s", w.Code, w.Body.String())
	}
	s.noteRouteHintAnswer("x.example", []netip.Addr{netip.MustParseAddr("203.0.113.1")})
	if n := s.hints().names.Len(); n != 0 {
		t.Fatalf("names kept while off: %d", n)
	}
	routeHintSeed(s, "y.example", "203.0.113.2")
	if h := routeHintGet(t, s).Hints; len(h) != 0 {
		t.Fatalf("hints while off: %+v", h)
	}
}
