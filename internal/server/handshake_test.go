package server

import (
	"context"
	"testing"
	"time"

	"wayhop/internal/health"
	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/pm"
)

// The health answer never waits for the router's tool, a reading is shared by the answers of ten seconds,
// and one that stopped coming is no answer.
func TestTunnelHandshakeIsReadBesideTheAnswer(t *testing.T) {
	s := gateSeed(t)
	cfg := s.config()
	cfg.Demo = false
	s.cfg = &cfg
	at, rx, reads, gate := time.Now().Add(-time.Minute).Truncate(time.Second), int64(148), 0, make(chan struct{}, 9)
	s.readHandshake = func(ctx context.Context, id, iface string) (health.Handshake, int64) {
		<-gate
		if reads++; id != "wg" || iface != "wr_1" {
			t.Errorf("read for %q %q", id, iface)
		}
		return health.Handshake{Known: true, At: at}, rx
	}
	if h := s.tunnelHandshake("wg", "wr_1"); h.Known {
		t.Errorf("answered before anything was read: %+v", h)
	}
	s.tunnelHandshake("wg", "wr_1") // while the first is under way
	gate <- struct{}{}
	s.bg.wg.Wait()
	for range 3 {
		if h := s.tunnelHandshake("wg", "wr_1"); !h.Known || !h.At.Equal(at) || !h.Heard.IsZero() {
			t.Errorf("after the reading: %+v", h)
		}
	}
	if s.bg.wg.Wait(); reads != 1 {
		t.Errorf("read %d times, want once", reads)
	}
	age := func(d time.Duration) {
		s.handshakes.mu.Lock()
		s.handshakes.by["wg\nwr_1"].at = time.Now().Add(-d)
		s.handshakes.mu.Unlock()
	}
	age(handshakeEvery + time.Second)
	if h := s.tunnelHandshake("wg", "wr_1"); !h.Known {
		t.Error("a reading eleven seconds old is thrown away before the next one is there")
	}
	gate <- struct{}{}
	if s.bg.wg.Wait(); reads != 2 {
		t.Errorf("read %d times, want twice", reads)
	}
	// Bytes that came between two readings came since the first of them, and that is remembered.
	heard := func() time.Duration { return time.Since(s.tunnelHandshake("wg", "wr_1").Heard).Round(time.Second) }
	if h := s.tunnelHandshake("wg", "wr_1"); !h.Heard.IsZero() {
		t.Errorf("nothing came, yet it was heard: %v", h.Heard)
	}
	next := func(d time.Duration, bytes int64) {
		age(d)
		rx = bytes
		s.tunnelHandshake("wg", "wr_1")
		gate <- struct{}{}
		s.bg.wg.Wait()
	}
	if next(20*time.Second, 180); heard() != 20*time.Second {
		t.Errorf("heard %v ago, want 20 s", heard())
	}
	if next(11*time.Second, 180); heard() != 20*time.Second {
		t.Errorf("nothing more came: heard %v ago, want 20 s", heard())
	}
	if next(11*time.Second, 32); heard() != 20*time.Second { // the interface was made anew
		t.Errorf("counted from zero again: heard %v ago, want 20 s", heard())
	}
	age(handshakeKept + time.Second)
	if h := s.tunnelHandshake("wg", "wr_1"); h.Known {
		t.Error("a reading over a minute old still answers")
	}
	gate <- struct{}{}
	s.bg.wg.Wait()
	age(handshakeKept + time.Second)
	s.readHandshake = func(context.Context, string, string) (health.Handshake, int64) { return health.Handshake{}, 0 }
	s.tunnelHandshake("other", "wr_2")
	if s.bg.wg.Wait(); len(s.handshakes.by) != 1 {
		t.Errorf("%d tunnels are remembered, want the one asked about", len(s.handshakes.by))
	}
	// What it had received before the first good reading may be days old.
	s.handshakes.by["other\nwr_2"].at = time.Now().Add(-11 * time.Second)
	s.readHandshake = func(context.Context, string, string) (health.Handshake, int64) {
		return health.Handshake{Known: true}, 999
	}
	s.tunnelHandshake("other", "wr_2")
	s.bg.wg.Wait()
	if h := s.tunnelHandshake("other", "wr_2"); !h.Known || !h.Heard.IsZero() {
		t.Errorf("the first good reading: %+v", h)
	}
	s.readHandshake = func(context.Context, string, string) (health.Handshake, int64) {
		t.Error("read")
		return health.Handshake{}, 0
	}
	s.tunnelHandshake("vless", "")
	s.cfg.Demo = true
	s.tunnelHandshake("demo", "awg0")
	s.bg.wg.Wait()
}

// After a firmware update the tunnel's settings are there and its packages are not: the connection was said to
// be blocked, and its owner sent to trace the way to the server.
func TestATunnelTheRouterHasNoPackagesFor(t *testing.T) {
	for _, c := range []struct {
		name            string
		installed, read bool
		id, iface, want string
	}{
		{"no packages", false, false, "wg", "wr_1", "WireGuard"},
		{"installed again, not read yet", true, false, "wg", "wr_1", "WireGuard"},
		{"all there", true, true, "wg", "wr_1", ""},
		{"AmneziaWG", true, true, "awg", "wr_2", "AmneziaWG"},
		{"another protocol", false, false, "vless", "wr_3", ""},
		{"not a tunnel of WayHop's", false, false, "wg", "wg0", ""},
		{"a connection deleted since", false, false, "gone", "wr_4", ""},
	} {
		s := wgServer(t, &wgRouter{installed: c.installed, read: c.read}, pm.Opkg)
		s.forgetCapabilities()
		for id, p := range map[string]model.Protocol{"wg": model.ProtoWireGuard, "awg": model.ProtoAmneziaWG, "vless": model.ProtoVLESS} {
			if err := s.store.UpsertEndpoint(model.Endpoint{ID: id, Name: id, Protocol: p, Engine: model.EngineSingBox, Server: "198.51.100.7", Port: 443}); err != nil {
				t.Fatal(err)
			}
		}
		if h, _ := s.askHandshake(context.Background(), c.id, c.iface); h.Lacks != c.want || h.Known || h.Stopped {
			t.Errorf("%s: %+v, want %q", c.name, h, c.want)
		}
	}
}

func TestAskHandshakeOnKeeneticOS(t *testing.T) {
	s := gateSeed(t)
	s.platformOf = func() platform.Platform { return platform.Keenetic }
	said, asked := "", ""
	s.underlay.show = func(_ context.Context, name string) (string, error) { asked = name; return said, nil }
	for _, c := range []struct {
		line  string
		known bool
		ago   time.Duration
	}{
		{"last-handshake: 17", true, 17 * time.Second},
		{"last-handshake: 2147483647", true, 2147483647 * time.Second}, // never
		{"online: no", false, 0},
	} {
		said = "interface-name: Wireguard3\n    link: up\n    peer:\n        " + c.line + "\n"
		h, _ := s.askHandshake(context.Background(), "wg", "nwg3")
		if h.Known != c.known || h.Known && (time.Since(h.At)-c.ago).Abs() > 2*time.Second || asked != "Wireguard3" {
			t.Errorf("%s: %+v, asked %q", c.line, h, asked)
		}
	}
	// Elsewhere that name is a device like any other, and no such tunnel is there.
	s.platformOf, asked = func() platform.Platform { return platform.OpenWrt }, ""
	if h, _ := s.askHandshake(context.Background(), "wg", "nwg3"); h.Known || asked != "" {
		t.Errorf("OpenWrt: %+v, asked %q", h, asked)
	}
}
