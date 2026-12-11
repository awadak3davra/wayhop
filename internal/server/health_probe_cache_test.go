package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"wayhop/internal/clash"
)

// /api/health needs no session. When the daemon does not manage the core it asks the core's own
// API whether it is up, and it asked on every request: a burst of health requests is one question
// to the core, not one each.
func TestHealthAsksTheCoreOncePerBurst(t *testing.T) {
	var asked atomic.Int32
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/proxies" {
			asked.Add(1)
			_, _ = w.Write([]byte(`{"proxies":{}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer core.Close()
	s := servererrorpaths_server(t)
	s.singbox = nil
	c, err := clash.New(strings.TrimPrefix(core.URL, "http://"), "")
	if err != nil {
		t.Fatal(err)
	}
	s.clash = c

	// The first caller has already hung up. Its request's end is not the answer everyone after it
	// is given: the question to the core has a time limit of its own.
	gone, hangUp := context.WithCancel(context.Background())
	hangUp()
	for i := 0; i < 25; i++ {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		if i == 0 {
			req = req.WithContext(gone)
		}
		s.handleHealth(w, req)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"running":true`) {
			t.Fatalf("request %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("25 health requests asked the core %d times, want once", n)
	}
}
