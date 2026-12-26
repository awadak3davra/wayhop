package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
)

func panelCertFor(t *testing.T, names ...string) *PanelCert {
	t.Helper()
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "key.pem")
	writePanelPair(t, cp, kp, names...)
	pc, err := LoadPanelCert(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	return pc
}

// upgradeRequest is a request that arrived on the router's address local (host:port) for host.
func upgradeRequest(method, target, host, local string, overTLS bool) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.Host = host
	r.RemoteAddr = "192.0.2.50:40000"
	a, _ := net.ResolveTCPAddr("tcp", local)
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, a))
	if overTLS {
		r.TLS = &tls.ConnectionState{}
	}
	return r
}

func TestPanelHTTPSTargetPicksANameTheBrowserCanUse(t *testing.T) {
	now := time.Now()
	exact := panelCertFor(t, "panel.example.org", "wayhop.lan")
	wild := panelCertFor(t, "*.k7f3q.example.net")
	public := panelCertFor(t, "panel.example.org")
	// One from the operator's own CA: wayhop.lan and the router's addresses.
	own := panelOwnCertFor(t, []string{"wayhop.lan"}, []net.IP{net.ParseIP("192.168.77.1"), net.ParseIP("fd77::1")})
	for _, tc := range []struct {
		name        string
		pc          *PanelCert
		host, local string
		want        string
	}{
		{"by IP: wayhop.lan, which the router's DNS answers, the same port", exact, "192.168.77.1:8088", "192.168.77.1:8088", "https://wayhop.lan:8088"},
		{"by a name the certificate carries: that name", exact, "panel.example.org:8088", "192.168.77.1:8088", "https://panel.example.org:8088"},
		{"by a name it does not carry: wayhop.lan", exact, "router.lan:8088", "192.168.77.1:8088", "https://wayhop.lan:8088"},
		{"without wayhop.lan: its first name", public, "192.168.77.1:8088", "192.168.77.1:8088", "https://panel.example.org:8088"},
		{"by an address the certificate carries: that address", own, "192.168.77.1:8088", "192.168.77.1:8088", "https://192.168.77.1:8088"},
		{"by IPv6: that address", own, "[fd77::1]:8088", "[fd77::1]:8088", "https://[fd77::1]:8088"},
		{"by an address it does not carry: the one the client came to", own, "router.lan:8088", "192.168.77.1:8088", "https://192.168.77.1:8088"},
		{"by the guest address it does not carry: wayhop.lan", own, "192.168.78.1:8088", "192.168.78.1:8088", "https://wayhop.lan:8088"},
		{"wildcard: the name of the address the client came to", wild, "192.168.78.1:8088", "192.168.78.1:8088", "https://192-168-78-1.k7f3q.example.net:8088"},
		{"wildcard: a public local address gets no name", wild, "198.51.100.7:8088", "198.51.100.7:8088", ""},
		{"no certificate", nil, "192.168.77.1:8088", "192.168.77.1:8088", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := upgradeRequest("GET", "/api/panel/https", tc.host, tc.local, false)
			if got := panelHTTPSTarget(tc.pc, r, now); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	// A certificate about to lapse is not offered: the browser would land on an address that fails
	// within the day.
	if got := panelHTTPSTarget(exact, upgradeRequest("GET", "/", "192.168.77.1:8088", "192.168.77.1:8088", false),
		now.Add(90*24*time.Hour-time.Hour)); got != "" {
		t.Fatalf("a certificate with an hour left was offered: %q", got)
	}
}

// The whole exchange: the plain page gets an address and a nonce, the probe over TLS echoes the nonce
// once to the page's own origin, and nothing else gets an answer.
func TestPanelProbeEchoesTheNonceOnceToThePanelsOwnOrigin(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	s.SetPanelCert(panelCertFor(t, "panel.example.org"))

	w := httptest.NewRecorder()
	s.handlePanelHTTPS(w, upgradeRequest("GET", "/api/panel/https", "127.0.0.1:8088", "127.0.0.1:8088", false))
	var ans panelHTTPSAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil || ans.URL != "https://panel.example.org:8088" || len(ans.Nonce) != 32 {
		t.Fatalf("answer %s (%v)", w.Body.String(), err)
	}
	// The expected answer is not the nonce: a server the name leads to receives the nonce and could
	// echo it, so an echo must not pass.
	if len(ans.Answer) != 32 || ans.Answer == ans.Nonce || strings.Contains(ans.Answer, ans.Nonce) {
		t.Fatalf("the expected answer %q is derivable from the nonce %q", ans.Answer, ans.Nonce)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the answer may be cached")
	}

	probe := func(origin string, overTLS bool) *httptest.ResponseRecorder {
		r := upgradeRequest("GET", "/api/panel/probe?n="+ans.Nonce, "panel.example.org:8088", "127.0.0.1:8088", overTLS)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		s.handlePanelProbe(w, r)
		return w
	}
	if w := probe("http://127.0.0.1:8088", false); w.Code != http.StatusNotFound {
		t.Fatalf("a probe over plain HTTP answered %d", w.Code)
	}
	if w := probe("https://evil.example.com", true); w.Code != http.StatusForbidden || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("a foreign origin got %d %q", w.Code, w.Header().Get("Access-Control-Allow-Origin"))
	}
	if w := probe("http://127.0.0.1:9999", true); w.Code != http.StatusForbidden {
		t.Fatalf("the panel's address on another port got %d", w.Code)
	}
	w = probe("http://127.0.0.1:8088", true)
	if w.Code != http.StatusOK || w.Header().Get("Access-Control-Allow-Origin") != "http://127.0.0.1:8088" {
		t.Fatalf("the panel's own origin got %d %q", w.Code, w.Header().Get("Access-Control-Allow-Origin"))
	}
	var echo map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &echo); err != nil || echo["a"] != ans.Answer || strings.Contains(w.Body.String(), ans.Nonce) {
		t.Fatalf("probe answered %s, want the answer %q and not the nonce", w.Body.String(), ans.Answer)
	}
	// Another router (another process) holds another key: its answer to the same nonce differs.
	if other := (&panelNonces{}).answer(ans.Nonce); other == ans.Answer {
		t.Fatal("two processes give the same answer to one nonce")
	}
	if w := probe("http://127.0.0.1:8088", true); w.Code != http.StatusNotFound {
		t.Fatalf("a spent nonce answered %d", w.Code)
	}
}

// Over TLS, or through a proxy on the router, there is nothing to move to.
func TestPanelHTTPSOffersNothingOverTLSOrThroughTheRoutersProxy(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	s.SetPanelCert(panelCertFor(t, "panel.example.org"))
	viaProxy := upgradeRequest("GET", "/api/panel/https", "panel.example.org", "127.0.0.1:8088", false)
	viaProxy.RemoteAddr = "127.0.0.1:50000"
	viaProxy.Header.Set("X-Forwarded-For", "203.0.113.9")
	for name, r := range map[string]*http.Request{
		"tls":   upgradeRequest("GET", "/api/panel/https", "panel.example.org:8088", "192.168.77.1:8088", true),
		"proxy": viaProxy,
	} {
		w := httptest.NewRecorder()
		s.handlePanelHTTPS(w, r)
		var ans panelHTTPSAnswer
		if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil || ans.URL != "" || ans.Nonce != "" {
			t.Fatalf("%s: %s", name, w.Body.String())
		}
	}
}

// The nonce set is bounded and nonces expire.
func TestPanelNoncesAreBoundedAndExpire(t *testing.T) {
	now := time.Now()
	n := &panelNonces{now: func() time.Time { return now }}
	first, _ := n.issue("a")
	// Many clients: the set stays bounded, the oldest goes.
	for i := 0; i < panelNonceMax+10; i++ {
		now = now.Add(time.Millisecond)
		if _, err := n.issue(fmt.Sprint("c", i)); err != nil {
			t.Fatal(err)
		}
	}
	if len(n.made) > panelNonceMax {
		t.Fatalf("%d nonces held", len(n.made))
	}
	if n.take(first) {
		t.Fatal("the oldest nonce survived the bound")
	}
	// One client asking in a loop spends its own share only: another browser keeps its nonce.
	n = &panelNonces{now: func() time.Time { return now }}
	keep, _ := n.issue("browser")
	for i := 0; i < panelNonceMax*2; i++ {
		now = now.Add(time.Millisecond)
		_, _ = n.issue("flood")
	}
	if !n.take(keep) {
		t.Fatal("one client's flood pushed out another client's nonce")
	}
	v, _ := n.issue("a")
	now = now.Add(panelNonceTTL)
	if n.take(v) {
		t.Fatal("an expired nonce was accepted")
	}
}

// The probe answers the page's origin on port 80 too, which a browser writes without the port.
func TestPanelProbeKnowsThePageOnPort80(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	r := upgradeRequest("GET", "/api/panel/probe", "wayhop.lan", "127.0.0.1:80", true)
	if !s.panelPlainOrigin("http://127.0.0.1", r) {
		t.Error("the panel's own page on port 80 was refused")
	}
	r = upgradeRequest("GET", "/api/panel/probe", "wayhop.lan", "127.0.0.1:8088", true)
	if s.panelPlainOrigin("http://127.0.0.1", r) {
		t.Error("a page on port 80 was taken for the panel on 8088")
	}
}
