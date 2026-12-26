package server

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// QA-247: a hint set aside by mistake comes back with restore, the Undo of "Set aside".
func TestRouteHintSetAsideIsUndone(t *testing.T) {
	s, _, _ := authTestServer(t)
	post := func(body string) {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleRouteHintIgnore(w, httptest.NewRequest(http.MethodPost, "/api/routehints/ignore", strings.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body.String())
		}
	}
	ignored := func() []string {
		c := s.config()
		if c.RouteHints == nil {
			return nil
		}
		return c.RouteHints.Ignore
	}
	post(`{"key":"media.example.com"}`)
	post(`{"key":"192.0.2.15"}`)
	if got := ignored(); !slices.Contains(got, "media.example.com") || !slices.Contains(got, "192.0.2.15") {
		t.Fatalf("set aside: %v", got)
	}
	post(`{"key":"Media.Example.com","restore":true}`)
	if got := ignored(); slices.Contains(got, "media.example.com") || !slices.Contains(got, "192.0.2.15") {
		t.Fatalf("after restore: %v", got)
	}
	// Restoring a key that is not set aside changes nothing and is not an error.
	post(`{"key":"other.example.org","restore":true}`)
	if got := ignored(); len(got) != 1 {
		t.Fatalf("after a no-op restore: %v", got)
	}
}
