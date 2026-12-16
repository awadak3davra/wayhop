package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"wayhop/internal/warp"
)

// fakeWarpAPI is Cloudflare's registration API as far as warp.go uses it. gone makes every read of a
// registration answer 401, as for one deleted at Cloudflare; limit makes a registration answer 429.
type fakeWarpAPI struct {
	regs, deletes atomic.Int32
	gone, limit   atomic.Bool
}

func (f *fakeWarpAPI) serve(t *testing.T) *httptest.Server {
	_, peer, _ := warp.NewKey()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dev := map[string]any{"id": "dev-" + string(rune('0'+f.regs.Load())), "account": map[string]any{},
			"config": map[string]any{"client_id": base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
				"interface": map[string]any{"addresses": map[string]any{"v4": "172.16.0.2", "v6": "2001:db8::1"}},
				"peers":     []any{map[string]any{"public_key": peer, "endpoint": map[string]any{"v4": "192.0.2.7:0", "ports": []int{2408, 500}}}}}}
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reg"):
			if f.limit.Load() {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			f.regs.Add(1)
			dev["id"] = "dev-" + string(rune('0'+f.regs.Load()))
			dev["token"] = "tok"
		case f.gone.Load() || r.Header.Get("Authorization") != "Bearer tok":
			w.WriteHeader(http.StatusUnauthorized)
			return
		case r.Method == http.MethodDelete:
			f.deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = json.NewEncoder(w).Encode(dev)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestWarpRegistersOnceAndBuildsTheConnection(t *testing.T) {
	s, h, cfgPath := authTestServer(t)
	s.cfgMu.Lock()
	s.cfg.Demo = false
	s.cfgMu.Unlock()
	cookie, csrf := setupAuth(t, h, false, nil)
	var api fakeWarpAPI
	srv := api.serve(t)
	s.warp.client = &warp.Client{HTTP: srv.Client(), Base: srv.URL}
	var probedHosts []string
	var probedPorts []int
	s.warp.probe = func(_ context.Context, p warp.Prober, hosts []string, ports []int) []warp.ProbeResult {
		if p.Reserved != [3]byte{} || p.PrivateKey == "" || p.PeerKey == "" {
			t.Errorf("the probe was not given the device: %+v", p)
		}
		probedHosts, probedPorts = hosts, ports
		return []warp.ProbeResult{{Addr: "198.51.100.1:500", MS: 30, OK: true}, {Addr: "192.0.2.7:500"}}
	}
	post := func(body string) *httptest.ResponseRecorder {
		return authRequest(t, h, http.MethodPost, "/api/warp", body, cookie, csrf, false)
	}

	if w := post(`{}`); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "terms") {
		t.Fatalf("registering without accepting the terms = %d %s", w.Code, w.Body)
	}
	if api.regs.Load() != 0 {
		t.Fatal("registered without the terms accepted")
	}
	w := post(`{"accept_terms":true,"awg":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("register = %d %s", w.Code, w.Body)
	}
	var got struct {
		Endpoint struct {
			ID, Name, Protocol, Server string
			Port                       int
		}
		Reused, Answered bool
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Endpoint.ID != warpEndpointID || got.Endpoint.Protocol != "amneziawg" || got.Endpoint.Server != "198.51.100.1" ||
		got.Endpoint.Port != 500 || got.Reused || !got.Answered {
		t.Fatalf("connection = %+v", got)
	}
	if len(probedHosts) == 0 || probedHosts[0] != "192.0.2.7" || len(probedPorts) != 2 || probedPorts[0] != 2408 {
		t.Fatalf("probed %v on %v: the registration's own address and ports go first", probedHosts, probedPorts)
	}
	raw, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(raw), `"warp"`) {
		t.Fatal("the registration was not saved")
	}

	// Again: read back, not registered again.
	w = post(`{}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"reused":true`) || api.regs.Load() != 1 {
		t.Fatalf("second call = %d %s, registrations %d", w.Code, w.Body, api.regs.Load())
	}
	for _, path := range []string{"/api/config", "/api/warp"} {
		w := authRequest(t, h, http.MethodGet, path, "", cookie, csrf, false)
		if strings.Contains(w.Body.String(), `"tok"`) || strings.Contains(w.Body.String(), s.config().Warp.PrivateKey) {
			t.Fatalf("%s shows the WARP token or key", path)
		}
	}

	// Deleted at Cloudflare: a new registration needs the terms again, and replaces the old one.
	api.gone.Store(true)
	if w := post(`{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("gone, no terms = %d %s", w.Code, w.Body)
	}
	api.gone.Store(false)
	s.cfgMu.Lock()
	s.cfg.Warp.Token = "stale" // what Cloudflare refuses, so the read says gone
	s.cfgMu.Unlock()
	if w := post(`{"accept_terms":true}`); w.Code != http.StatusOK || api.regs.Load() != 2 || s.config().Warp.Token != "tok" {
		t.Fatalf("re-register = %d %s, registrations %d", w.Code, w.Body, api.regs.Load())
	}

	if w := authRequest(t, h, http.MethodDelete, "/api/warp", "", cookie, csrf, false); w.Code != http.StatusOK || api.deletes.Load() != 1 {
		t.Fatalf("delete = %d %s", w.Code, w.Body)
	}
	if s.config().Warp != nil {
		t.Fatal("the registration is still stored after delete")
	}

	api.limit.Store(true)
	if w := post(`{"accept_terms":true}`); w.Code != http.StatusTooManyRequests || s.config().Warp != nil {
		t.Fatalf("429 at Cloudflare = %d %s", w.Code, w.Body)
	}
}

func TestWarpCandidates(t *testing.T) {
	hosts, ports := warpCandidates(warp.Device{PeerV4: warp.Candidates[2], Host: "engage.cloudflareclient.com:2408"})
	if hosts[0] != warp.Candidates[2] || len(hosts) != len(warp.Candidates) {
		t.Fatalf("hosts %v: the device's own first, no duplicate", hosts)
	}
	if len(ports) != 4 || ports[0] != 2408 {
		t.Fatalf("ports %v", ports)
	}
}
