package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// What Review and the routing preview say about the setup carries no credential: a list's address keeps
// its token in the query or in the sign-in, and people send screenshots of Review.
func TestReviewShowsNoListToken(t *testing.T) {
	for _, mode := range []string{"hybrid", "fast"} {
		s, h, _ := authTestServer(t)
		cookie, csrf := setupAuth(t, h, false, nil)
		s.cfgMu.Lock()
		s.cfg.RoutingMode = mode
		s.cfgMu.Unlock()
		p := s.store.Profile()
		p.Endpoints = append(p.Endpoints, model.Endpoint{ID: "vl1", Name: "Proxy", Enabled: true, Engine: "singbox", Protocol: "vless",
			Server: "203.0.113.8", Port: 443, Params: map[string]any{"uuid": "6f1c2a9e-0b7d-4e55-9a4c-3f2d1e0c9b8a"}})
		p.RoutingLists = append(p.RoutingLists, model.RoutingList{ID: "names", Name: "Names", Enabled: true, Outbound: "vl1", Format: "binary",
			Source: "https://user:SiGnIn0042@lists.example.net/names.srs?token=QuErY0042", Manual: []string{"198.51.100.0/24"}})
		if err := s.store.Replace(p); err != nil {
			t.Fatal(err)
		}
		said := false
		for _, path := range []string{"/api/apply/plan", "/api/changeset", "/api/pbr/preview"} {
			w := authRequest(t, h, http.MethodGet, path, "", cookie, csrf, false)
			if w.Code != http.StatusOK {
				t.Fatalf("%s = %d %s", path, w.Code, w.Body)
			}
			body := w.Body.String()
			said = said || strings.Contains(body, "remote rule-set of list names not kernel-routed")
			for _, secret := range []string{"SiGnIn0042", "QuErY0042", "6f1c2a9e-0b7d-4e55-9a4c-3f2d1e0c9b8a"} {
				if strings.Contains(body, secret) {
					t.Errorf("%s mode: %s shows %s", mode, path, secret)
				}
			}
		}
		if !said {
			t.Errorf("%s mode: nothing says the kernel leaves the list's rule-set out", mode)
		}
	}
}

// The browser keeps no answer of the API on its disk, whether or not the handler thought of it.
func TestAPIAnswersAreNotCached(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/routing/catalog" {
			w.Header().Set("Cache-Control", "no-cache")
		}
	}))
	for path, want := range map[string]string{"/api/dns": "no-store", "/api/routing/catalog": "no-cache", "/app.js": ""} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if got := w.Header().Get("Cache-Control"); got != want {
			t.Errorf("%s: Cache-Control = %q, want %q", path, got, want)
		}
	}
}
