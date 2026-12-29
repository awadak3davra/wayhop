package server

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
)

// proxiedRequestFrom is a request from remote with the given headers, as a proxy on the router sends it.
func proxiedRequestFrom(t *testing.T, handler http.Handler, remote, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Host = "localhost"
	request.RemoteAddr = remote
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		request.Header.Set(k, v)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestProxyHeaderReading(t *testing.T) {
	req := func(remote string, headers map[string]string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return r
	}
	xff := map[string]string{"X-Forwarded-For": "203.0.113.9, 198.51.100.4"}
	for _, c := range []struct {
		name      string
		r         *http.Request
		proxied   bool
		local     bool
		https     bool
		forwarded string
	}{
		{"ssh tunnel", req("127.0.0.1:5000", nil), false, true, false, ""},
		{"ipv6 loopback", req("[::1]:5000", nil), false, true, false, ""},
		{"keendns", req("127.0.0.1:5000", map[string]string{"X-Forwarded-For": "198.51.100.4", "X-Forwarded-Proto": "https"}), true, false, true, "198.51.100.4"},
		{"client wrote its own first", req("127.0.0.1:5000", xff), true, false, false, "198.51.100.4"},
		{"proto only", req("127.0.0.1:5000", map[string]string{"X-Forwarded-Proto": "https, http"}), true, false, true, ""},
		{"real-ip only", req("127.0.0.1:5000", map[string]string{"X-Real-IP": "198.51.100.4"}), true, false, false, ""},
		{"garbage", req("127.0.0.1:5000", map[string]string{"X-Forwarded-For": "unknown"}), true, false, false, ""},
		{"with port", req("127.0.0.1:5000", map[string]string{"X-Forwarded-For": "198.51.100.4:4431"}), true, false, false, "198.51.100.4"},
		{"lan host with headers", req("192.0.2.10:5000", map[string]string{"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https"}), false, false, false, ""},
	} {
		if got := viaRouterProxy(c.r); got != c.proxied {
			t.Errorf("%s: proxied = %v, want %v", c.name, got, c.proxied)
		}
		if got := fromRouterItself(c.r); got != c.local {
			t.Errorf("%s: fromRouterItself = %v, want %v", c.name, got, c.local)
		}
		if got := requestHTTPS(c.r); got != c.https {
			t.Errorf("%s: requestHTTPS = %v, want %v", c.name, got, c.https)
		}
		if got := forwardedClient(c.r); got != c.forwarded {
			t.Errorf("%s: forwardedClient = %q, want %q", c.name, got, c.forwarded)
		}
	}
	if !requestHTTPS(req("127.0.0.1:5000", map[string]string{"X-Forwarded-Proto": " HTTPS , http"})) {
		t.Error("the first value counts, however it is written")
	}
	tlsReq := req("192.0.2.10:5000", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	if !requestHTTPS(tlsReq) {
		t.Error("a TLS connection is HTTPS")
	}
}

// KeenDNS connects from 127.0.0.1: a visitor it forwards must not get the router's own standing and
// answer first-run setup after the window closed. An SSH tunnel (no proxy headers) still does.
func TestAuthSetupWindowIgnoresLoopbackFromAProxy(t *testing.T) {
	s, handler, cfgPath := authTestServer(t)
	s.cfgMu.Lock()
	s.cfg.Demo = false
	s.cfg.TrustProxyHeaders = true // the way in is on: the window still does not open for it
	s.cfgMu.Unlock()
	pinAuthClock(s, 24*time.Hour)
	headers := map[string]string{"X-Forwarded-For": "198.51.100.4", "X-Forwarded-Proto": "https"}
	status := authResponse(t, proxiedRequestFrom(t, handler, "127.0.0.1:50000", http.MethodGet, "/api/auth/status", "", headers))
	if status["setup_window_open"] != false {
		t.Fatalf("status through the proxy = %v", status)
	}
	for _, body := range []string{authSetupBody, `{"skip":true}`} {
		got := proxiedRequestFrom(t, handler, "127.0.0.1:50000", http.MethodPost, "/api/auth/setup", body, headers)
		if got.Code != http.StatusForbidden {
			t.Fatalf("setup %s through the proxy = %d %s", body, got.Code, got.Body.String())
		}
	}
	if stored := storedAuth(t, cfgPath); stored.Disabled || stored.PasswordHash != "" {
		t.Fatalf("a proxied setup wrote the credential: %+v", stored)
	}
	if got := authRequestFrom(t, handler, "127.0.0.1:50000", http.MethodPost, "/api/auth/setup", authSetupBody); got.Code != http.StatusCreated {
		t.Fatalf("setup over an SSH tunnel = %d %s", got.Code, got.Body.String())
	}
}

// Behind KeenDNS every visitor's peer is 127.0.0.1. With TrustProxyHeaders each counts as the client
// the proxy named, so one visitor's failures do not lock out another. (Without it they are refused
// outright: TestRouterProxyGuard.)
func TestAuthLockoutPerForwardedClient(t *testing.T) {
	for _, trust := range []bool{true} {
		s, handler, _ := authTestServer(t)
		pinAuthClock(s, 0)
		setupAuth(t, handler, false, nil)
		s.cfgMu.Lock()
		s.cfg.TrustProxyHeaders = trust
		s.cfgMu.Unlock()
		bad := `{"username":"` + authTestUser + `","password":"definitely-wrong"}`
		attacker := map[string]string{"X-Forwarded-For": "203.0.113.66"}
		for attempt := 1; attempt <= authMaxFailures; attempt++ {
			// What the attacker writes into the header itself comes first and decides nothing.
			attacker["X-Forwarded-For"] = "192.0.2." + string(rune('0'+attempt)) + ", 203.0.113.66"
			if got := proxiedRequestFrom(t, handler, "127.0.0.1:4242", http.MethodPost, "/api/auth/login", bad, attacker); got.Code != http.StatusUnauthorized {
				t.Fatalf("trust=%v attempt %d = %d %s", trust, attempt, got.Code, got.Body.String())
			}
		}
		if got := proxiedRequestFrom(t, handler, "127.0.0.1:4242", http.MethodPost, "/api/auth/login", bad, attacker); got.Code != http.StatusTooManyRequests {
			t.Fatalf("trust=%v: the attacker after %d failures = %d, want 429", trust, authMaxFailures, got.Code)
		}
		owner := map[string]string{"X-Forwarded-For": "198.51.100.4"}
		got := proxiedRequestFrom(t, handler, "127.0.0.1:4242", http.MethodPost, "/api/auth/login", bad, owner)
		if want := map[bool]int{true: http.StatusUnauthorized, false: http.StatusTooManyRequests}[trust]; got.Code != want {
			t.Fatalf("trust=%v: another visitor = %d, want %d", trust, got.Code, want)
		}
	}
}

// Through an HTTPS proxy on the router the session cookie is Secure, as it is over TLS.
func TestAuthCookieSecureBehindHTTPSProxy(t *testing.T) {
	s, handler, _ := authTestServer(t)
	pinAuthClock(s, 0)
	s.cfgMu.Lock()
	s.cfg.TrustProxyHeaders = true
	s.cfgMu.Unlock()
	headers := map[string]string{"X-Forwarded-For": "198.51.100.4", "X-Forwarded-Proto": "https"}
	got := proxiedRequestFrom(t, handler, "127.0.0.1:4242", http.MethodPost, "/api/auth/setup", authSetupBody, headers)
	if got.Code != http.StatusCreated {
		t.Fatalf("setup inside the window through the proxy = %d %s", got.Code, got.Body.String())
	}
	cookies := got.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("session cookie behind an HTTPS proxy = %+v, want Secure", cookies)
	}
}

// Access through a proxy on the router is off until the operator turns it on: every request such a
// proxy forwards is refused, the sign-in page and its assets included. A request from the local
// network, and one made on the router itself, are not affected.
func TestRouterProxyGuard(t *testing.T) {
	s, handler, _ := authTestServer(t)
	pinAuthClock(s, 0)
	viaKeenDNS := map[string]string{"X-Forwarded-For": "198.51.100.4", "X-Forwarded-Proto": "https"}
	for _, path := range []string{"/", "/api/auth/status", "/app.js"} {
		got := proxiedRequestFrom(t, handler, "127.0.0.1:4242", http.MethodGet, path, "", viaKeenDNS)
		if got.Code != http.StatusForbidden || !strings.Contains(got.Body.String(), "Settings > Security") {
			t.Fatalf("%s through the proxy while off = %d %q", path, got.Code, got.Body.String())
		}
	}
	if got := proxiedRequestFrom(t, handler, "127.0.0.1:4242", http.MethodGet, "/api/auth/status", "", nil); got.Code != http.StatusOK {
		t.Fatalf("on the router itself = %d", got.Code)
	}
	// A header from a LAN peer proves nothing and is not read.
	if got := proxiedRequestFrom(t, handler, "192.168.1.20:4242", http.MethodGet, "/api/auth/status", "", viaKeenDNS); got.Code != http.StatusOK {
		t.Fatalf("from the LAN with a forwarded header = %d", got.Code)
	}
	s.cfgMu.Lock()
	s.cfg.TrustProxyHeaders = true
	s.cfgMu.Unlock()
	if got := proxiedRequestFrom(t, handler, "127.0.0.1:4242", http.MethodGet, "/api/auth/status", "", viaKeenDNS); got.Code != http.StatusOK {
		t.Fatalf("through the proxy while on = %d", got.Code)
	}
}

// Switching the way in off from a page opened through it is refused: the next request would be.
func TestRouterProxyCannotSwitchItselfOff(t *testing.T) {
	s := &Server{}
	old := config.Default()
	old.TrustProxyHeaders = true
	s.cfg = old
	next := *old
	next.TrustProxyHeaders = false
	whole, err := json.Marshal(next) // the field is left out when false: whole settings without it
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ body, rev string }{{string(whole), configRev(old)}, {`{"trust_proxy_headers":false}`, ""}} {
		r := httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(c.body))
		r.RemoteAddr = "127.0.0.1:4242"
		r.Header.Set("X-Forwarded-For", "198.51.100.4")
		if c.rev != "" {
			r.Header.Set("If-Match", c.rev)
		}
		w := httptest.NewRecorder()
		s.handlePutConfig(w, r)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "local network") {
			t.Fatalf("switch-off through the proxy (revision %q) = %d %s", c.rev, w.Code, w.Body.String())
		}
	}
}

// Every cookie: out of reach of scripts and other sites, and marked for HTTPS only where the page is. One
// that takes another away over HTTPS too, or the browser would let anyone on the way plant it again.
func TestEveryCookieIsKeptFromScriptsAndOtherSites(t *testing.T) {
	for _, https := range []bool{false, true} {
		r := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
		if https {
			r.TLS = &tls.ConnectionState{}
		}
		for name, write := range map[string]func(http.ResponseWriter){
			"session gone":  func(w http.ResponseWriter) { clearSessionCookie(w, r) },
			"browser gone":  func(w http.ResponseWriter) { setRememberCookie(w, r, "") },
			"browser known": func(w http.ResponseWriter) { setRememberCookie(w, r, "x") },
			"plain gone":    func(w http.ResponseWriter) { clearPlainCookie(w, r, authSessionCookie, "/") },
		} {
			w := httptest.NewRecorder()
			write(w)
			c := w.Result().Cookies()
			if len(c) != 1 || !c[0].HttpOnly || c[0].SameSite != http.SameSiteStrictMode || c[0].Secure != https ||
				(c[0].MaxAge < 0) != (name != "browser known") {
				t.Errorf("%s, https %v: %+v", name, https, c)
			}
		}
	}
}
