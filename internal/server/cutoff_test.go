package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/netdiag"
	"wayhop/internal/platform"
)

// Settings that cut the operator off or stop the home's internet are refused when they are saved.

// putConfigFrom saves the live settings with one change, as a page open from remote does.
func putConfigFrom(t *testing.T, s *Server, remote string, change func(*config.Config)) *httptest.ResponseRecorder {
	t.Helper()
	next := s.config()
	change(&next)
	body, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(string(body)))
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	s.handlePutConfig(w, r)
	return w
}

const lanPeer, tunnelPeer = "192.0.2.20:4242", "127.0.0.1:4242"

// A panel nobody signs in to, opened through KeenDNS, handed the router to every visitor.
func TestProxyAccessNeedsAPassword(t *testing.T) {
	s, handler, _ := authTestServer(t)
	pinAuthClock(s, 0)
	on := func(c *config.Config) { c.TrustProxyHeaders = true }
	if got := authRequest(t, handler, http.MethodPost, "/api/auth/setup", `{"skip":true}`, nil, "", false); got.Code != http.StatusCreated {
		t.Fatalf("skip = %d %s", got.Code, got.Body.String())
	}
	if w := putConfigFrom(t, s, lanPeer, on); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "has no password") {
		t.Fatalf("switched on without a password = %d %s", w.Code, w.Body.String())
	}
	if len(s.openPanelRows()) != 0 {
		t.Fatal("a closed panel is reported open")
	}
	// Both already there: other saves pass, the full check warns, and the box can be cleared.
	s.cfgMu.Lock()
	s.cfg.TrustProxyHeaders = true
	s.cfgMu.Unlock()
	if w := putConfigFrom(t, s, lanPeer, func(c *config.Config) { c.BlockQUIC = true }); w.Code != http.StatusOK {
		t.Fatalf("an unrelated save = %d %s", w.Code, w.Body.String())
	}
	if rows := s.openPanelRows(); len(rows) != 1 || rows[0].Status != "warn" {
		t.Fatalf("open panel rows = %+v", rows)
	}
	if w := putConfigFrom(t, s, lanPeer, func(c *config.Config) { c.TrustProxyHeaders = false }); w.Code != http.StatusOK {
		t.Fatalf("switched off = %d %s", w.Code, w.Body.String())
	}
	if got := authRequest(t, handler, http.MethodPost, "/api/auth/setup", authSetupBody, nil, "", false); got.Code != http.StatusCreated {
		t.Fatalf("set a password = %d %s", got.Code, got.Body.String())
	}
	if w := putConfigFrom(t, s, lanPeer, on); w.Code != http.StatusOK {
		t.Fatalf("switched on with a password = %d %s", w.Code, w.Body.String())
	}
	if len(s.openPanelRows()) != 0 {
		t.Fatal("a panel with a password is reported open")
	}
}

func TestNoPasswordIsRefusedWhileProxyAccessIsOn(t *testing.T) {
	s, handler, cfgPath := authTestServer(t)
	pinAuthClock(s, 0)
	s.cfg.TrustProxyHeaders = true
	got := authRequest(t, handler, http.MethodPost, "/api/auth/setup", `{"skip":true}`, nil, "", false)
	if got.Code != http.StatusBadRequest || !strings.Contains(got.Body.String(), "needs a password") {
		t.Fatalf("skip = %d %s", got.Code, got.Body.String())
	}
	if storedAuth(t, cfgPath).Disabled {
		t.Fatal("the refused choice was stored")
	}
	if got := authRequest(t, handler, http.MethodPost, "/api/auth/setup", authSetupBody, nil, "", false); got.Code != http.StatusCreated {
		t.Fatalf("setup = %d %s", got.Code, got.Body.String())
	}
}

// The daemon exits when it cannot open its port at start: a taken one is refused before it is saved.
func TestPanelPortTakenIsRefused(t *testing.T) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	taken := ln.Addr().(*net.TCPAddr).Port
	move := func(port int) func(*config.Config) {
		return func(c *config.Config) { c.Ports.UI, c.Listen = port, ":"+strconv.Itoa(port) }
	}
	s := cfgFileServer(t)
	w := putConfigFrom(t, s, lanPeer, move(taken))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "already in use") {
		t.Fatalf("a taken port = %d %s", w.Code, w.Body.String())
	}
	// The port the daemon answers on is its own, also after another one was saved without a restart.
	s.boundListen = ":" + strconv.Itoa(taken)
	if w := putConfigFrom(t, s, lanPeer, move(taken)); w.Code != http.StatusOK {
		t.Fatalf("back to its own port = %d %s", w.Code, w.Body.String())
	}
	// Started with -listen on another port, a save of something else sends the file's port back.
	s = cfgFileServer(t)
	s.boundListen, s.cfg.Listen, s.cfg.Ports.UI = ":18099", ":18099", taken
	if w := putConfigFrom(t, s, lanPeer, func(c *config.Config) { c.BlockQUIC = true }); w.Code != http.StatusOK {
		t.Fatalf("an unrelated save of a -listen run = %d %s", w.Code, w.Body.String())
	}
	free, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Skip(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()
	if w := putConfigFrom(t, s, lanPeer, move(port)); w.Code != http.StatusOK {
		t.Fatalf("a free port = %d %s", w.Code, w.Body.String())
	}
	// Asked, not kept: the port is free again right after the save.
	if again, err := net.Listen("tcp", ":"+strconv.Itoa(port)); err != nil {
		t.Fatalf("the check kept the port: %v", err)
	} else {
		again.Close()
	}
}

func TestPanelOnLoopbackOnlyOverATunnel(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		s := cfgFileServer(t)
		move := func(c *config.Config) { c.Listen = net.JoinHostPort(host, strconv.Itoa(c.Ports.UI)) }
		w := putConfigFrom(t, s, lanPeer, move)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "opens on the router only") {
			t.Fatalf("%s from the LAN = %d %s", host, w.Code, w.Body.String())
		}
		s.boundListen = s.cfg.Listen
		if w := putConfigFrom(t, s, tunnelPeer, move); w.Code != http.StatusOK {
			t.Fatalf("%s over a tunnel = %d %s", host, w.Code, w.Body.String())
		}
		// Stored, it does not stop other saves.
		if w := putConfigFrom(t, s, lanPeer, func(c *config.Config) { c.BlockQUIC = true }); w.Code != http.StatusOK {
			t.Fatalf("%s stored, another save = %d %s", host, w.Code, w.Body.String())
		}
	}
}

func TestResetKeepsAnUnknownModeOut(t *testing.T) {
	s := cfgFileServer(t)
	s.cfg.RoutingMode, s.cfg.Gateway = "nonsense", true
	if w := opshandlers_post(s.handleConfigReset, "/api/config/reset", ""); w.Code != http.StatusOK {
		t.Fatalf("reset = %d %s", w.Code, w.Body.String())
	}
	if got := s.config(); got.RoutingMode != "" || !got.Gateway {
		t.Fatalf("mode %q gateway %v", got.RoutingMode, got.Gateway)
	}
}

// A typed entry as wide as the internet turned one list into the default route of the whole home.
func TestListForEveryoneCannotCoverTheInternet(t *testing.T) {
	s, _, _ := authTestServer(t)
	save := func(rl model.RoutingList) *httptest.ResponseRecorder {
		body, err := json.Marshal(rl)
		if err != nil {
			t.Fatal(err)
		}
		return opshandlers_post(s.handleUpsertRoutingList, "/api/routing", string(body))
	}
	list := func(scope string, entries ...string) model.RoutingList {
		rl := model.RoutingList{ID: "wide", Name: "Wide", Outbound: "block", Enabled: true, Manual: entries, ScopeMode: scope}
		if scope == "only" || scope == "except" {
			rl.ScopeGroups = []string{"tv"}
		}
		return rl
	}
	for _, e := range []string{"0.0.0.0/0", " 0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/2", "::/0", "2000::/3", "::ffff:0.0.0.0/96"} {
		if w := save(list("", "example.com", e)); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "almost the whole internet") {
			t.Errorf("%q for everyone = %d %s", e, w.Code, w.Body.String())
		}
	}
	for _, e := range []string{"10.0.0.0/8", "fc00::/7", "224.0.0.0/3", "104.16.0.0/12", "0.0.0.0"} {
		if w := save(list("all", e)); w.Code != http.StatusOK {
			t.Errorf("%q = %d %s", e, w.Code, w.Body.String())
		}
	}
	if err := s.store.UpsertDeviceGroup(model.DeviceGroup{ID: "tv", Name: "TV", Members: []model.DeviceMember{{IP: "192.0.2.7"}}}); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"only", "except"} {
		if w := save(list(scope, "0.0.0.0/0")); w.Code != http.StatusOK {
			t.Errorf("%s chosen devices = %d %s", scope, w.Code, w.Body.String())
		}
	}
	// The same entries, now for everyone.
	if w := save(list("", "0.0.0.0/0")); w.Code != http.StatusBadRequest {
		t.Errorf("widened to everyone = %d %s", w.Code, w.Body.String())
	}
	// Stored by an older version: it stays editable, another one is not added.
	if err := s.store.UpsertRoutingList(list("", "0.0.0.0/0")); err != nil {
		t.Fatal(err)
	}
	if w := save(list("", "0.0.0.0/0", "example.com")); w.Code != http.StatusOK {
		t.Errorf("edit of a stored one = %d %s", w.Code, w.Body.String())
	}
	if w := save(list("", "0.0.0.0/0", "::/0")); w.Code != http.StatusBadRequest {
		t.Errorf("a second one = %d %s", w.Code, w.Body.String())
	}
}

// A target at home answers with the internet gone; one that never answers undoes every Apply.
func TestFailSafeTargetAtHomeOrSilent(t *testing.T) {
	s := cfgFileServer(t)
	answers := true
	s.failSafePingOf = func(context.Context, string, int) netdiag.PingResult {
		return netdiag.PingResult{Ran: true, Ok: answers}
	}
	aim := func(target string) *httptest.ResponseRecorder {
		return putConfigFrom(t, s, lanPeer, func(c *config.Config) { c.FailSafe.Target = target })
	}
	for _, home := range []string{"10.77.0.1", "127.0.0.1", "localhost", "169.254.1.1", "fe80::1", "fd00::1", "0.0.0.0"} {
		if w := aim(home); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "inside your home") {
			t.Errorf("%s = %d %s", home, w.Code, w.Body.String())
		}
	}
	if w := aim("9.9.9.9"); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "failsafe_silent") {
		t.Fatalf("an answering target = %d %s", w.Code, w.Body.String())
	}
	answers = false
	if w := putConfigFrom(t, s, lanPeer, func(c *config.Config) { c.BlockQUIC = true }); strings.Contains(w.Body.String(), "failsafe_silent") {
		t.Fatalf("a save that leaves the target alone pinged it: %s", w.Body.String())
	}
	if w := aim("8.8.8.8"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"failsafe_silent":true`) || s.config().FailSafe.Target != "8.8.8.8" {
		t.Fatalf("a silent target is saved with a warning = %d %s", w.Code, w.Body.String())
	}
}

func TestReviewSaysThatHomeDevicesAreLeftOut(t *testing.T) {
	mode := func(m string, gw bool) config.Config { return config.Config{RoutingMode: m, Gateway: gw} }
	list := &model.Profile{RoutingLists: []model.RoutingList{{ID: "a", Outbound: "nl", Enabled: true}}}
	route := &model.Profile{Rules: []model.Rule{{ID: "default", Default: true, Outbound: "nl"}}}
	nothing := &model.Profile{RoutingLists: []model.RoutingList{{ID: "a", Outbound: "nl"}, {ID: "b", Outbound: "direct", Enabled: true}},
		Rules: []model.Rule{{ID: "default", Default: true, Outbound: "direct"}}}
	for _, tc := range []struct {
		name string
		from config.Config
		to   config.Config
		prof *model.Profile
		plat platform.Platform
		want bool
	}{
		{"mixed chosen", mode("hybrid", false), mode("mixed", false), list, platform.OpenWrt, true},
		{"auto that means mixed", mode("fast", false), mode("", false), route, platform.OpenWrt, true},
		{"auto that means TUN", mode("fast", false), mode("", true), list, platform.OpenWrt, false},
		{"it was mixed already", mode("", false), mode("mixed", false), list, platform.OpenWrt, false},
		{"nothing to lose", mode("fast", false), mode("mixed", false), nothing, platform.OpenWrt, false},
		{"the router carries the lists", mode("fast", false), mode("mixed", false), list, platform.Keenetic, false},
	} {
		f, ok := homeLeftOutFinding(tc.from, tc.to, tc.prof, tc.plat)
		if ok != tc.want || ok && f.Blocks != platform.BlocksNothing {
			t.Errorf("%s: %v %+v", tc.name, ok, f)
		}
	}
}

// Blocking type A with no site is blocking the internet; AAAA alone is a normal thing to block.
// A site's address pasted into a DNS rule was refused as "not a site name", while a routing list takes it.
func TestDNSRuleReadsAPastedLink(t *testing.T) {
	rule := func(names ...string) *model.DNSSettings {
		return &model.DNSSettings{Rules: []model.DNSRule{{ID: "r", DomainSuffix: names, Server: "s"}}}
	}
	for _, c := range []struct {
		old, in []string
		want    string // the names stored; "" is a refusal
	}{
		{nil, []string{"https://www.example.org/watch?v=1"}, "example.org"},
		{nil, []string{"site.example:8443", "a.example, b.example"}, "site.example a.example b.example"},
		{nil, []string{"http://site.example/", "site.example", "lan", ".sub.example"}, "site.example lan .sub.example"},
		{nil, []string{"https://site.example/a", "https://site.example/b"}, "site.example"},
		{nil, []string{"http://192.0.2.1/"}, ""},
		{nil, []string{"*.site.example"}, "site.example"},
		{nil, []string{"site.*"}, ""},
		{nil, []string{"https://site.example/list.srs"}, ""},
		{[]string{"old.example/x"}, []string{"old.example/x", "site.example/x"}, "old.example/x site.example"},
	} {
		next := rule(c.in...)
		msg := dnsRuleEntryProblem(rule(c.old...), next)
		if c.want == "" && !strings.Contains(msg, strconv.Quote(c.in[0])) {
			t.Errorf("%q: the refusal %q does not name what was typed", c.in, msg)
		}
		if got := strings.Join(next.Rules[0].DomainSuffix, " "); (msg == "") != (c.want != "") || c.want != "" && got != c.want {
			t.Errorf("%q: stored %q, refusal %q, want %q", c.in, got, msg, c.want)
		}
	}
}

func TestDNSRuleCannotBlockEverySite(t *testing.T) {
	plane := func(rules ...model.DNSRule) *model.DNSSettings { return &model.DNSSettings{Rules: rules} }
	block := func(id string, types ...string) model.DNSRule {
		return model.DNSRule{ID: id, Server: "reject", QueryType: types}
	}
	for _, types := range [][]string{{"A"}, {"a"}, {"1"}, {"AAAA", "A"}} {
		if msg := dnsRuleEntryProblem(nil, plane(block("r", types...))); !strings.Contains(msg, "every site") {
			t.Errorf("%v = %q", types, msg)
		}
	}
	site := block("r", "A")
	site.DomainSuffix = []string{"example.com"}
	through := block("r", "A")
	through.Server = "secure"
	for _, r := range []model.DNSRule{block("r", "AAAA"), block("r", "HTTPS"), site, through} {
		if msg := dnsRuleEntryProblem(nil, plane(r)); msg != "" {
			t.Errorf("%+v = %q", r, msg)
		}
	}
	// One stored by an older version does not stop other edits of the page.
	if msg := dnsRuleEntryProblem(plane(block("r", "A")), plane(block("r", "A"), block("s", "AAAA"))); msg != "" {
		t.Errorf("a stored one = %q", msg)
	}
	if msg := dnsRuleEntryProblem(plane(site), plane(block("r", "A"))); msg == "" {
		t.Error("the site taken out of a rule was not noticed")
	}
}
