package server

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/core"
)

const tunnelnames_config = `{"dns":{"servers":[{"type":"hosts","tag":"wayhop-tunnels","path":["x"]}]},"endpoints":[` +
	`{"type":"wireguard","tag":"home","peers":[{"address":"Home.example.test"},{"address":"192.0.2.5"}]},` +
	`{"type":"wireguard","tag":"office","peers":[{"address":"office.example.test"}]}]}`

// tunnelnames_server runs a stand-in core on tunnelnames_config; answers is what the names are found to be.
func tunnelnames_server(t *testing.T) (s *Server, answer func(name string, addrs ...string), file func() string) {
	if os.PathSeparator != '/' {
		t.Skip("a shell script stands in for the core")
	}
	s = serverjobs_newServer(t)
	dir := t.TempDir()
	s.cfgMu.Lock()
	s.cfg.Demo = false
	s.cfg.SingBox.Config = filepath.Join(dir, "singbox.json")
	s.cfgMu.Unlock()
	bin := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.cfg.SingBox.Config, []byte(tunnelnames_config), 0o600); err != nil {
		t.Fatal(err)
	}
	s.singbox = core.New(bin, s.cfg.SingBox.Config)
	s.singbox.SetPreStart(s.ensureCoreFiles)
	var mu sync.Mutex
	known := map[string][]netip.Addr{}
	was := tunnelLookup
	tunnelLookup = func(_ context.Context, n string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		if a := known[n]; a != nil {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
	t.Cleanup(func() { tunnelLookup = was; _ = s.singbox.Stop() })
	answer = func(name string, addrs ...string) {
		mu.Lock()
		defer mu.Unlock()
		known[name] = nil
		for _, a := range addrs {
			known[name] = append(known[name], netip.MustParseAddr(a))
		}
	}
	return s, answer, func() string {
		b, _ := os.ReadFile(filepath.Join(dir, "tunnel-names"))
		return strings.ReplaceAll(strings.TrimSpace(string(b)), "\n", "; ")
	}
}

// The core starts whatever the names are found to be, and is given a server's address when there is one.
func TestTunnelNamesFoundAfterTheCoreStarted(t *testing.T) {
	s, answer, file := tunnelnames_server(t)
	if err := s.singbox.Start(); err != nil {
		t.Fatal(err)
	}
	if got := file(); got != "192.0.2.1 home.example.test; 192.0.2.1 office.example.test" {
		t.Fatalf("the core started with %q", got)
	}
	var f tunnelFollow
	now := time.Now()
	started := s.singbox.StartedAt()
	s.tunnelNamesPass(context.Background(), &f, now)
	if !s.singbox.StartedAt().Equal(started) {
		t.Fatal("the core was restarted with nothing found")
	}
	if !s.tunnelNameMissing("home") || s.tunnelNameMissing("other") {
		t.Error("the panel is not told which connection's server is not found")
	}
	answer("office.example.test", "2001:db8::8", "192.0.2.8")
	answer("home.example.test", "0.0.0.0") // a blocklist's answer
	for range 3 {
		s.tunnelNamesPass(context.Background(), &f, now)
	}
	if s.singbox.StartedAt().Equal(started) || !s.singbox.Running() {
		t.Fatal("the core was not restarted for a server that was found")
	}
	if got := file(); got != "192.0.2.1 home.example.test; 192.0.2.8 office.example.test" {
		t.Errorf("the core has %q", got)
	}
	if s.tunnelNamesPass(context.Background(), &f, now); !s.tunnelNameMissing("home") || s.tunnelNameMissing("office") {
		t.Error("the panel is told of the wrong connection")
	}
	// An Apply looks before the core is loaded, and keeps what it does not find.
	answer("home.example.test", "192.0.2.7")
	answer("office.example.test")
	s.askTunnelNames(context.Background(), []byte(tunnelnames_config))
	if got := file(); got != "192.0.2.7 home.example.test; 192.0.2.8 office.example.test" {
		t.Errorf("after an Apply: %q", got)
	}
	// A name no connection has any more leaves the file.
	s.askTunnelNames(context.Background(), []byte(strings.Replace(tunnelnames_config, "office.example.test", "192.0.2.6", 1)))
	if got := file(); got != "192.0.2.7 home.example.test" {
		t.Errorf("with one name: %q", got)
	}
	if fi, err := os.Stat(filepath.Join(filepath.Dir(s.cfg.SingBox.Config), "tunnel-names")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the file is %v, %v", fi, err)
	}
}

// Only a silent server is asked about, only an address seen twice a minute apart is a move, and restarts
// keep their distance.
func TestTunnelFollow(t *testing.T) {
	a := func(s ...string) (out []netip.Addr) {
		for _, x := range s {
			out = append(out, netip.MustParseAddr(x))
		}
		return out
	}
	have := map[string]netip.Addr{"home": netip.MustParseAddr("192.0.2.7")}
	var f tunnelFollow
	f.core(time.Now(), map[string][]string{"wg": {"home"}})
	silent := false
	asked := func(n int) (c int) {
		for range n {
			c += len(f.ask(have, func(string) bool { return silent }))
		}
		return c
	}
	if n := asked(40); n != 0 {
		t.Errorf("a server that answers was asked about %d times", n)
	}
	silent = true
	if n := asked(40); n != 10 {
		t.Errorf("a silent one was asked about %d times in ten minutes, want 10", n)
	}
	for _, step := range []struct {
		all   []netip.Addr
		moved bool
	}{
		{a("192.0.2.7", "192.0.2.9"), false},  // still there
		{a("192.0.2.10"), false},              // seen once
		{a("192.0.2.11"), false},              // something else again: a pool, not a move
		{a("192.0.2.12", "192.0.2.11"), true}, // the same as a minute ago
	} {
		if got := f.moved(have, map[string][]netip.Addr{"home": step.all}); (len(got) != 0) != step.moved || step.moved && got["home"] != a("192.0.2.11")[0] {
			t.Errorf("%v: moved %v", step.all, got)
		}
	}
	// A name never found is asked for less and less.
	have = nil
	f.core(time.Now(), map[string][]string{"wg": {"home"}})
	if n := asked(240); n < 12 || n > 18 {
		t.Errorf("a name that is not found was asked for %d times in an hour", n)
	}
	now := time.Now()
	var gaps []time.Duration
	for range 10 {
		start := now
		for !f.mayRestart(now) {
			now = now.Add(time.Minute)
		}
		gaps = append(gaps, now.Sub(start))
		f.restarted(now)
	}
	if gaps[0] != 0 || gaps[1] != 2*time.Minute || gaps[2] != 4*time.Minute || gaps[9] != 6*time.Hour {
		t.Errorf("restarts came after %v", gaps)
	}
	now = now.Add(25 * time.Hour)
	if f.restarted(now); f.lastWait != tunnelNamesWait {
		t.Errorf("a day later the next one waits %v", f.lastWait)
	}
}
