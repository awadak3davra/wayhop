package server

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
// the proxy named, so one visitor's failures do not lock out another; without it they share a bucket.
func TestAuthLockoutPerForwardedClient(t *testing.T) {
	for _, trust := range []bool{true, false} {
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
