package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/config"
	"wayhop/internal/generator"
	"wayhop/internal/health"
)

// The servers a WireGuard connection inside sing-box calls by name, for the cores that look a name up only
// as they start (generator.wgNamesFromFile). The daemon finds the addresses and keeps them in a hosts file
// the core reads, so that a router with no DNS yet, or a name that is gone, does not stop the core, and a
// server that moved is followed.

const (
	tunnelNamesTick = 15 * time.Second
	// tunnelNamesLook is every how many ticks silent servers are asked about, once a minute.
	tunnelNamesLook = 4
	// tunnelNamesTimeout bounds one round of lookups; an Apply waits for one.
	tunnelNamesTimeout = 3 * time.Second
	// A restart stops everything the core carries for some seconds, so one follows another only after
	// tunnelNamesWait, doubled up to tunnelNamesMaxWait until half a day passes without one.
	tunnelNamesWait    = 2 * time.Minute
	tunnelNamesMaxWait = 6 * time.Hour
)

// noTunnelAddr stands in for a server whose name is not found: an address nobody has (RFC 5737).
var noTunnelAddr = netip.AddrFrom4([4]byte{192, 0, 2, 1})

// tunnelLookup asks the router's resolver. A variable for the tests.
var tunnelLookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", name+".")
}

func tunnelNamesFile(c config.Config) string {
	return path.Join(path.Dir(filepath.ToSlash(c.SingBox.Config)), "tunnel-names")
}

// tunnelNamesIn are the servers' names by connection in a core config that reads them from the file.
func tunnelNamesIn(cfg []byte) map[string][]string {
	if !bytes.Contains(cfg, []byte(`"`+generator.TunnelNamesTag+`"`)) {
		return nil
	}
	var c struct {
		Endpoints []map[string]any `json:"endpoints"`
	}
	if json.Unmarshal(cfg, &c) != nil {
		return nil
	}
	out := map[string][]string{}
	for _, ep := range c.Endpoints {
		if tag, _ := ep["tag"].(string); len(generator.WGServerNames(ep)) != 0 {
			out[tag] = generator.WGServerNames(ep)
		}
	}
	return out
}

func readTunnelNames(file string) map[string]netip.Addr {
	out := map[string]netip.Addr{}
	b, _ := os.ReadFile(file)
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			if a, err := netip.ParseAddr(f[0]); err == nil {
				out[f[1]] = a
			}
		}
	}
	return out
}

// saveTunnelNames writes the names of the core config cfg with the addresses of now, then the ones the file
// already has, then none. Nothing is written when nothing changed: the file is on the router's flash.
func (s *Server) saveTunnelNames(names map[string][]string, now map[string]netip.Addr) error {
	if len(names) == 0 {
		return nil
	}
	file := tunnelNamesFile(s.config())
	have, want := readTunnelNames(file), map[string]netip.Addr{}
	for _, l := range names {
		for _, n := range l {
			a, ok := now[n]
			if !ok {
				a, ok = have[n]
			}
			if !ok {
				a = noTunnelAddr
			}
			want[n] = a
		}
	}
	if maps.Equal(have, want) {
		return nil
	}
	var b strings.Builder
	for _, n := range slices.Sorted(maps.Keys(want)) {
		b.WriteString(want[n].String() + " " + n + "\n")
	}
	return atomicfile.Write(file, []byte(b.String()), 0o600)
}

// ensureCoreFiles puts in place what the core's config reads besides itself; it runs before every start of
// the core, under its lock, so nothing is looked up here.
func (s *Server) ensureCoreFiles() error {
	if cfg, err := os.ReadFile(s.config().SingBox.Config); err == nil {
		if err := s.saveTunnelNames(tunnelNamesIn(cfg), nil); err != nil {
			log.Printf("core: the tunnels' server addresses were not saved: %v", err)
		}
	}
	return s.ensureCoreRuleSets()
}

// askTunnelNames looks up the servers of a config about to be loaded, while the core that may be answering
// the router's DNS still runs.
func (s *Server) askTunnelNames(ctx context.Context, cfg []byte) {
	names := tunnelNamesIn(cfg)
	if len(names) == 0 || s.config().Demo {
		return
	}
	now := map[string]netip.Addr{}
	for n, all := range lookupTunnels(ctx, slices.Concat(slices.Collect(maps.Values(names))...)) {
		now[n] = tunnelAddr(all)
	}
	if err := s.saveTunnelNames(names, now); err != nil {
		log.Printf("core: the tunnels' server addresses were not saved: %v", err)
	}
}

// lookupTunnels asks for the names together; those not found are left out.
func lookupTunnels(ctx context.Context, names []string) map[string][]netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, tunnelNamesTimeout)
	defer cancel()
	type answer struct {
		name string
		all  []netip.Addr
	}
	slices.Sort(names)
	names = slices.Compact(names)
	answers := make(chan answer, len(names))
	for _, n := range names {
		go func() {
			l, _ := tunnelLookup(ctx, n)
			var all []netip.Addr
			for _, a := range l {
				if a = a.Unmap(); !a.IsUnspecified() && !a.IsLoopback() { // a blocklist's answer is not a server
					all = append(all, a)
				}
			}
			answers <- answer{n, all}
		}()
	}
	out := map[string][]netip.Addr{}
	for range names {
		if a := <-answers; len(a.all) != 0 {
			out[a.name] = a.all
		}
	}
	return out
}

// tunnelAddr is the address to call: IPv4 where there is one, as the core's other connections do.
func tunnelAddr(all []netip.Addr) netip.Addr {
	if i := slices.IndexFunc(all, netip.Addr.Is4); i >= 0 {
		return all[i]
	}
	return all[0]
}

// tunnelFound reports a name the file has a real address for.
func tunnelFound(have map[string]netip.Addr, name string) bool {
	a, ok := have[name]
	return ok && a != noTunnelAddr
}

// tunnelNameMissing reports a connection in the core whose server's name is not found, for the panel's
// reason: the core does not know, it has an address.
func (s *Server) tunnelNameMissing(id string) bool {
	m := s.tunnelMissing.Load()
	return m != nil && (*m)[id]
}

// tunnelFollow is what the loop knows of the running core's named servers.
type tunnelFollow struct {
	started time.Time // of the core names are of
	names   map[string][]string
	ticks   int
	// The names not found are asked for again after 1, 2, 4... ticks.
	askAt, pause int
	// next holds a new address seen once. It has to be there a minute later too: a provider's name that
	// answers something else every time has not moved.
	next     map[string]netip.Addr
	last     time.Time // of the last restart
	lastWait time.Duration
}

// core starts over for a core that was started again.
func (f *tunnelFollow) core(started time.Time, names map[string][]string) {
	f.started, f.names, f.ticks, f.askAt, f.pause, f.next = started, names, 0, 1, 1, map[string]netip.Addr{}
}

// ask returns the names to look up on this tick: those the core has no address for, and those of the
// connections that are silent.
func (f *tunnelFollow) ask(have map[string]netip.Addr, silent func(id string) bool) []string {
	f.ticks++
	missing := f.ticks >= f.askAt
	if missing {
		f.pause = min(f.pause*2, 20)
		f.askAt = f.ticks + f.pause
	}
	var out []string
	for id, names := range f.names {
		for _, n := range names {
			if !tunnelFound(have, n) {
				if missing {
					out = append(out, n)
				}
			} else if f.ticks%tunnelNamesLook == 0 && silent(id) {
				out = append(out, n)
			}
		}
	}
	return out
}

// moved returns the addresses the core has to be given.
func (f *tunnelFollow) moved(have map[string]netip.Addr, answers map[string][]netip.Addr) map[string]netip.Addr {
	out := map[string]netip.Addr{}
	for n, all := range answers {
		switch next, seen := f.next[n]; {
		case !tunnelFound(have, n):
			out[n] = tunnelAddr(all)
		case slices.Contains(all, have[n]):
			delete(f.next, n)
		case seen && slices.Contains(all, next):
			out[n] = next
		default:
			f.next[n] = tunnelAddr(all)
		}
	}
	return out
}

// mayRestart keeps restarts apart, and restarted counts one.
func (f *tunnelFollow) mayRestart(now time.Time) bool {
	return f.last.IsZero() || now.Sub(f.last) >= f.lastWait
}

func (f *tunnelFollow) restarted(now time.Time) {
	if f.last.IsZero() || now.Sub(f.last) >= 2*tunnelNamesMaxWait {
		f.lastWait = tunnelNamesWait
	} else if f.lastWait *= 2; f.lastWait > tunnelNamesMaxWait {
		f.lastWait = tunnelNamesMaxWait
	}
	f.last = now
}

// tunnelNamesLoop finds the servers whose names were not found when the core started, and follows the ones
// that moved. Idle where the core's config reads no names from the file.
func (s *Server) tunnelNamesLoop(ctx context.Context) {
	t := time.NewTicker(tunnelNamesTick)
	defer t.Stop()
	var f tunnelFollow
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.tunnelNamesPass(ctx, &f, time.Now())
		}
	}
}

func (s *Server) tunnelNamesPass(ctx context.Context, f *tunnelFollow, now time.Time) {
	if s.config().Demo || s.singbox == nil || !s.singbox.Running() || s.routingIsOff() {
		return
	}
	if at := s.singbox.StartedAt(); !at.Equal(f.started) {
		cfg, err := os.ReadFile(s.config().SingBox.Config)
		if err != nil {
			return
		}
		f.core(at, tunnelNamesIn(cfg))
	}
	if len(f.names) == 0 {
		s.tunnelMissing.Store(nil)
		return
	}
	have := readTunnelNames(tunnelNamesFile(s.config()))
	missing := map[string]bool{}
	for id, l := range f.names {
		missing[id] = slices.ContainsFunc(l, func(n string) bool { return !tunnelFound(have, n) })
	}
	s.tunnelMissing.Store(&missing)
	names := f.ask(have, s.exitIsSilent)
	if len(names) == 0 {
		return
	}
	moved := f.moved(have, lookupTunnels(ctx, names))
	if len(moved) == 0 || !f.mayRestart(now) {
		return
	}
	if s.restartCore("restart for a tunnel server's new address", func() error { return s.saveTunnelNames(f.names, moved) }) {
		f.restarted(now)
		log.Printf("core: restarted: %s has a new address, and this sing-box looks it up only as it starts", strings.Join(slices.Sorted(maps.Keys(moved)), ", "))
	}
}

// exitIsSilent reports a connection that does not answer. While every one is silent the monitor holds them
// as they were and says the fault is local; two tunnels to one server at home look the same.
func (s *Server) exitIsSilent(id string) bool {
	if s.monitor == nil {
		return false
	}
	if s.monitor.LocalFault() {
		return true
	}
	for _, v := range s.monitor.Snapshot() {
		if v.ID == id {
			return v.State == string(health.Down)
		}
	}
	return false
}
