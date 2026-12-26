package server

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The panel's port answers both schemes, so host:port alone names two origins: a mutating request
// must come from a page of its own connection's scheme. Behind the router's own proxy the browser's
// scheme is not visible here and is not checked.
func TestSameOriginGuardComparesTheScheme(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	guard := sameOriginGuard(ok)
	for _, tc := range []struct {
		name    string
		tls     bool
		proxied bool
		origin  string
		want    int
	}{
		{"https page to TLS", true, false, "https://panel.example.org:8088", http.StatusNoContent},
		{"http page to TLS", true, false, "http://panel.example.org:8088", http.StatusForbidden},
		{"http page to plain", false, false, "http://panel.example.org:8088", http.StatusNoContent},
		{"https page to plain", false, false, "https://panel.example.org:8088", http.StatusForbidden},
		{"https page through the router proxy", false, true, "https://panel.example.org:8088", http.StatusNoContent},
		{"other host over TLS", true, false, "https://evil.example.com:8088", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/apply", nil)
			r.Host = "panel.example.org:8088"
			r.Header.Set("Origin", tc.origin)
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if tc.proxied {
				r.RemoteAddr = "127.0.0.1:41000"
				r.Header.Set("X-Forwarded-For", "192.0.2.7")
			}
			w := httptest.NewRecorder()
			guard.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d", w.Code, tc.want)
			}
		})
	}
}

// Over HTTPS the session lives in the __Host- cookie, and only that one is read: a cookie planted
// through a plain-HTTP page under the same name does not sign the HTTPS page in.
func TestSessionCookieOverHTTPSIsHostPrefixedAndTheOnlyOneRead(t *testing.T) {
	m := newAuthManager(nil)
	secureReq := httptest.NewRequest(http.MethodPost, "https://panel.example.org:8088/api/auth/login", nil)
	secureReq.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	if _, err := m.newSession(w, secureReq, "admin"); err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-wayhop_session" || !cookies[0].Secure || cookies[0].Path != "/" || cookies[0].Domain != "" {
		t.Fatalf("cookie over HTTPS: %+v", cookies)
	}
	again := httptest.NewRequest(http.MethodGet, "https://panel.example.org:8088/api/state", nil)
	again.TLS = &tls.ConnectionState{}
	again.AddCookie(cookies[0])
	if _, ok := m.sessionForRequest(again, false); !ok {
		t.Fatal("the __Host- cookie does not sign the HTTPS page in")
	}

	// A session handed out to a plain page, presented over HTTPS under the plain name.
	plainReq := httptest.NewRequest(http.MethodPost, "http://panel.example.org:8088/api/auth/login", nil)
	pw := httptest.NewRecorder()
	if _, err := m.newSession(pw, plainReq, "admin"); err != nil {
		t.Fatal(err)
	}
	pc := pw.Result().Cookies()
	if len(pc) != 1 || pc[0].Name != "wayhop_session" || pc[0].Secure {
		t.Fatalf("cookie over plain HTTP: %+v", pc)
	}
	planted := httptest.NewRequest(http.MethodGet, "https://panel.example.org:8088/api/state", nil)
	planted.TLS = &tls.ConnectionState{}
	planted.AddCookie(pc[0])
	if _, ok := m.sessionForRequest(planted, false); ok {
		t.Fatal("a plain-name cookie signed the HTTPS page in")
	}
	plainAgain := httptest.NewRequest(http.MethodGet, "http://panel.example.org:8088/api/state", nil)
	plainAgain.AddCookie(pc[0])
	if _, ok := m.sessionForRequest(plainAgain, false); !ok {
		t.Fatal("the plain page lost its own session")
	}
}
