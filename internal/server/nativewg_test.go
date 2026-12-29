package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/platform"
	"wayhop/internal/pm"
	"wayhop/internal/updater"
)

// wgRouter is an OpenWrt router: what is installed, what its netifd has read, and what was done to it.
type wgRouter struct {
	installed, read, sticky bool
	did                     []string
	fail                    string
}

func (r *wgRouter) Run(_ context.Context, name string, args ...string) (string, error) {
	cmd := name + " " + strings.Join(args, " ")
	r.did = append(r.did, cmd)
	if cmd == r.fail {
		return "Collected errors", errors.New("exit status 255")
	}
	r.installed = r.installed || cmd == "opkg install wireguard-tools"
	return "", nil
}

func (r *wgRouter) caps() platform.Capabilities {
	c := platform.Capabilities{Platform: string(platform.OpenWrt), Native: map[string]bool{"wireguard": r.installed}, NetifdProtos: map[string]bool{"static": true}}
	switch {
	case r.installed && r.read:
		c.NetifdProtos["wireguard"] = true
	case r.installed:
		c.NetifdUnread = []string{"wireguard"}
	}
	return c
}

func wgServer(t *testing.T, r *wgRouter, kind pm.Kind) *Server {
	t.Helper()
	s := gateSeed(t)
	cfg := s.config()
	cfg.Demo = false
	s.cfg = &cfg
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.uciReader = func() (string, string, error) { return "", zoneUCI(), nil }
	s.updater = updater.New(t.TempDir(), "amd64", nil).WithPM(pm.Manager{Kind: kind, Runner: r})
	s.detectCaps = r.caps
	s.networkRestartOf = func() error {
		if s.applyMu.TryLock() {
			s.applyMu.Unlock()
			t.Error("the network service restarts while an Apply may start")
		}
		if r.did = append(r.did, "restart"); r.fail == "restart" {
			return errors.New("no")
		}
		r.read = !r.sticky
		return nil
	}
	free, step := wgFreeBytes, wgWaitStep
	wgFreeBytes, wgWaitStep = func(string) (uint64, bool) { return 8 << 20, true }, time.Millisecond
	t.Cleanup(func() { s.stopBackground(); wgFreeBytes, wgWaitStep = free, step })
	return s
}

func TestNativeWireGuardIsBroughtByOneRequest(t *testing.T) {
	const update, install = "opkg update", "opkg install wireguard-tools"
	for _, c := range []struct {
		name   string
		r      wgRouter
		free   uint64
		need   string
		did    []string
		failed string
	}{
		{"a fresh router", wgRouter{}, 8 << 20, "install", []string{update, install, "restart"}, ""},
		{"packages, and no restart since", wgRouter{installed: true}, 8 << 20, "restart", []string{"restart"}, ""},
		{"one package list of several is out of reach", wgRouter{fail: update}, 8 << 20, "install", []string{update, install, "restart"}, ""},
		{"no such package", wgRouter{fail: install}, 8 << 20, "install", []string{update, install}, "install"},
		{"no room", wgRouter{}, 1 << 19, "install", nil, "room"},
		{"no network service", wgRouter{installed: true, fail: "restart"}, 8 << 20, "restart", []string{"restart"}, "restart"},
		{"netifd does not take it", wgRouter{installed: true, sticky: true}, 8 << 20, "restart", []string{"restart"}, "wait"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &c.r
			s := wgServer(t, r, pm.Opkg)
			wgFreeBytes = func(string) (uint64, bool) { return c.free, true }
			set := s.capabilitySet(context.Background(), true)
			if got := s.wgNeed(set); got != c.need {
				t.Fatalf("needs %q, want %q", got, c.need)
			}
			if s.letRouterRun(set) == "" {
				t.Error("a connection refused for want of sing-box does not name the router")
			}
			w := httptest.NewRecorder()
			s.handleNativeWireGuard(w, httptest.NewRequest(http.MethodPost, "/api/native/wireguard", nil))
			if w.Code != http.StatusAccepted {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			s.bg.wg.Wait()
			if !slices.Equal(r.did, c.did) {
				t.Errorf("did %q, want %q", r.did, c.did)
			}
			w = httptest.NewRecorder()
			s.handleTunnelZones(w, httptest.NewRequest(http.MethodGet, "/api/native/zones", nil))
			want := `"wireguard_failed":"` + c.failed + `"`
			if b := w.Body.String(); !strings.Contains(b, want) || !strings.Contains(b, `"wireguard_busy":false`) || strings.Contains(b, `"wireguard":true`) != (c.failed == "") {
				t.Errorf("then says %s, want %s", b, want)
			}
			if !pmMu.TryLock() {
				t.Fatal("package operations stay locked")
			}
			pmMu.Unlock()
		})
	}
}

func TestNativeWireGuardOnlyWhereItHelps(t *testing.T) {
	ask := func(s *Server) int {
		w := httptest.NewRecorder()
		s.handleNativeWireGuard(w, httptest.NewRequest(http.MethodPost, "/api/native/wireguard", nil))
		s.bg.wg.Wait()
		return w.Code
	}
	for name, set := range map[string]func(*Server, *wgRouter){
		"runs it already":    func(_ *Server, r *wgRouter) { r.installed, r.read = true, true },
		"no package manager": func(s *Server, r *wgRouter) { s.updater = s.updater.WithPM(pm.Manager{}) },
		"KeeneticOS":         func(s *Server, _ *wgRouter) { s.platformOf = func() platform.Platform { return platform.Keenetic } },
		"the probe failed": func(s *Server, _ *wgRouter) {
			s.detectCaps = func() platform.Capabilities { return platform.Capabilities{Platform: string(platform.OpenWrt)} }
		},
	} {
		r := &wgRouter{}
		s := wgServer(t, r, pm.Opkg)
		if set(s, r); ask(s) != http.StatusConflict || len(r.did) != 0 {
			t.Errorf("%s: did %q", name, r.did)
		}
	}
	r := &wgRouter{}
	s := wgServer(t, r, pm.Opkg)
	pmMu.Lock()
	code := ask(s)
	pmMu.Unlock()
	if code != http.StatusConflict || len(r.did) != 0 {
		t.Errorf("beside another package operation: %d, did %q", code, r.did)
	}
}
