package server

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/dnsfwd"
	"wayhop/internal/model"
	"wayhop/internal/nativedns"
	"wayhop/internal/platform"
)

// routerDNSRig is a router whose applied plane asks for the forward, with dnsmasq's conf-dir in a folder
// of the test: silent is WayHop's resolver not answering, deaf dnsmasq not resolving with the forward.
type routerDNSRig struct {
	s            *Server
	dir          string
	restarts     int
	silent, deaf bool
}

func newRouterDNSRig(t *testing.T, dns model.DNSSettings) *routerDNSRig {
	t.Helper()
	s, _, _ := owRoutingDNSServer(t, nil, false)
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	r := &routerDNSRig{s: s, dir: filepath.Join(t.TempDir(), "dnsmasq.d")}
	if err := os.MkdirAll(r.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	glob, dir, isRAM, restart, alive, up, ask, why := fastDNSConfGlob, fastDNSDefaultConfDir, fastDNSIsRAM, fastDNSRestart, fastDNSAlive,
		fastDNSUpstream, routerDNSAsk, fastDNSResolverProblem
	step, version := fastDNSVerifyStep, fastDNSVersion
	t.Cleanup(func() {
		fastDNSVersion = version
		fastDNSConfGlob, fastDNSDefaultConfDir, fastDNSIsRAM, fastDNSRestart, fastDNSAlive = glob, dir, isRAM, restart, alive
		fastDNSUpstream, routerDNSAsk, fastDNSResolverProblem, fastDNSVerifyStep = up, ask, why, step
	})
	fastDNSConfGlob, fastDNSDefaultConfDir, fastDNSVerifyStep = filepath.Join(t.TempDir(), "none.*"), r.dir, time.Millisecond
	fastDNSIsRAM = func(string) bool { return true }
	fastDNSRestart = func(context.Context) error { r.restarts++; return nil }
	fastDNSAlive = func(context.Context, bool) error { return nil }
	fastDNSResolverProblem = func(context.Context) string { return "" }
	fastDNSVersion = func(context.Context) (string, error) { return "Dnsmasq version 2.90  Copyright", nil }
	routerDNSAsk = func(context.Context, int) error {
		if r.silent {
			return errors.New("no answer")
		}
		return nil
	}
	fastDNSUpstream = func(context.Context) error {
		if r.deaf && r.file() != "" {
			return errors.New("no answer through it")
		}
		return nil
	}

	r.apply(dns)
	srv, err := dnsfwd.New(dnsfwd.Config{Listen: "127.0.0.1:0", Upstreams: []dnsfwd.Upstream{{Type: "udp", Addr: "192.0.2.53"}}})
	if err != nil {
		t.Fatal(err)
	}
	s.nativeResolver.srv = srv
	return r
}

func (r *routerDNSRig) apply(dns model.DNSSettings) {
	rev := *r.s.committedRevision()
	rev.At++
	rev.Desired = &appliedDesired{Config: *r.s.cfg, Profile: model.Profile{DNS: &dns}}
	rev.Materialization.Core.Action = ExecutionEnsureAbsent
	r.s.recordApplied(true, &rev)
}

func (r *routerDNSRig) file() string {
	b, _ := os.ReadFile(filepath.Join(r.dir, routerDNSFile.conf))
	return string(b)
}

// again is the loop's next turn once every pause is over.
func (r *routerDNSRig) again() {
	r.s.routerDNS.mu.Lock()
	r.s.routerDNS.retryAt, r.s.routerDNS.at = time.Time{}, time.Time{}
	r.s.routerDNS.mu.Unlock()
	r.s.reconcileRouterDNS(context.Background())
}

func (r *routerDNSRig) want(t *testing.T, when string, on bool, restarts int) {
	t.Helper()
	content := ""
	if on {
		content = routerDNSContent(r.s.cfg.Ports.DNS, true)
	}
	if st := r.s.routerDNSStatus(); r.file() != content || r.restarts != restarts || st.On != on {
		t.Fatalf("%s: file %q, %d restarts, status %+v; want on=%v after %d restarts", when, r.file(), r.restarts, st, on, restarts)
	}
}

var forwarded = model.DNSSettings{Enabled: true, ServeClients: true, ForwardRouter: true, LeakProof: true}

// The resolver answers, then dnsmasq is pointed at it, once.
func TestRouterDNSIsPointedAtAResolverThatAnswers(t *testing.T) {
	r := newRouterDNSRig(t, forwarded)
	r.silent = true
	r.s.reconcileRouterDNS(context.Background())
	r.want(t, "a silent resolver (a clock in the past, no Internet yet)", false, 0)
	if st := r.s.routerDNSStatus(); !st.Wanted || !strings.Contains(st.Error, "does not answer") {
		t.Fatalf("status = %+v, want the reason", st)
	}
	r.silent = false
	r.s.reconcileRouterDNS(context.Background())
	r.want(t, "before the pause is over", false, 0)
	r.again()
	r.want(t, "once it answers", true, 1)
	r.again()
	r.again()
	r.want(t, "later turns", true, 1)
	if err := os.Remove(filepath.Join(r.dir, routerDNSFile.conf)); err != nil {
		t.Fatal(err)
	}
	r.again()
	r.want(t, "a file somebody removed", true, 2)
}

// dnsmasq that resolves nothing through the forward gets its own servers back, and is not restarted
// every few seconds for another try.
func TestRouterDNSIsTakenBackWhenNamesDoNotResolve(t *testing.T) {
	r := newRouterDNSRig(t, forwarded)
	r.deaf = true
	r.s.reconcileRouterDNS(context.Background())
	r.want(t, "names do not resolve", false, 2)
	var waits []time.Duration
	for range 8 {
		r.again()
		waits = append(waits, r.s.routerDNS.wait)
	}
	if waits[0] != 2*time.Minute || waits[len(waits)-1] != routerDNSRetryMax {
		t.Fatalf("pauses = %v, want them doubling up to %v", waits, routerDNSRetryMax)
	}
	r.deaf = false
	r.apply(forwarded) // another Apply starts anew
	r.s.reconcileRouterDNS(context.Background())
	if r.file() == "" || r.s.routerDNSStatus().Error != "" {
		t.Fatalf("after another Apply: file %q, status %+v", r.file(), r.s.routerDNSStatus())
	}
}

func TestRouterDNSLetsGo(t *testing.T) {
	ctx := context.Background()
	t.Run("answering devices goes off", func(t *testing.T) {
		r := newRouterDNSRig(t, forwarded)
		r.again()
		r.apply(model.DNSSettings{Enabled: true, ForwardRouter: true})
		r.s.reconcileNativeResolver(ctx)
		r.want(t, "off", false, 2)
	})
	t.Run("routing is switched off", func(t *testing.T) {
		r := newRouterDNSRig(t, forwarded)
		r.again()
		if err := r.s.removeDNSForward(ctx); err != nil {
			t.Fatal(err)
		}
		r.want(t, "off", false, 2)
	})
	t.Run("the daemon stops", func(t *testing.T) {
		r := newRouterDNSRig(t, forwarded)
		r.again()
		r.s.StopRouterDNS()
		r.want(t, "stopped", false, 2)
	})
	t.Run("nothing holds the port", func(t *testing.T) {
		r := newRouterDNSRig(t, forwarded)
		r.again()
		r.s.nativeResolver.srv = nil
		r.again()
		r.want(t, "gone for a moment", true, 1)
		srv := r.s.nativeResolver.srv
		r.s.nativeResolver.srv, r.s.routerDNS.gone = &dnsfwd.Server{}, time.Now().Add(-time.Hour)
		r.again()
		r.s.nativeResolver.srv = srv
		r.again()
		r.want(t, "gone for a moment once more", true, 1)
		r.s.routerDNS.gone = time.Now().Add(-routerDNSGrace)
		r.again()
		r.want(t, "gone for good", false, 2)
	})
	// Only encrypted servers are allowed: the provider's are no stand-in for them.
	for _, strict := range []bool{true, false} {
		t.Run("the resolver goes silent, encrypted only "+strconv.FormatBool(strict), func(t *testing.T) {
			dns := forwarded
			dns.LeakProof = strict
			r := newRouterDNSRig(t, dns)
			r.again()
			r.silent = true
			r.again()
			r.want(t, "one miss", true, 1)
			r.again()
			if strict {
				r.want(t, "silent", true, 1)
				return
			}
			r.want(t, "silent", false, 2)
			r.silent = false
			r.again()
			r.want(t, "answers again", true, 3)
		})
	}
}

// The self-check says when the whole house waits for DNS servers that are silent, and when dnsmasq has
// not been connected.
func TestTheSelfCheckOfTheRoutersDNS(t *testing.T) {
	r := newRouterDNSRig(t, forwarded)
	probe := func(context.Context, string) error { return nil }
	row := func(want, summary string) {
		t.Helper()
		if got := r.s.dnsForwardCheckOf(context.Background(), probe); got.Status != want || !strings.Contains(got.Summary, summary) {
			t.Fatalf("row = %+v, want %s: %s", got, want, summary)
		}
	}
	r.silent = true
	r.again()
	row("warn", "not connected")
	r.silent = false
	r.again()
	row("pass", "answers")
	r.silent = true
	row("fail", "gets no answer")
}

// The DNS page says which servers are asked past a tunnel that is down.
func TestAskedWithoutTunnel(t *testing.T) {
	p := nativeResolverTestProfile(
		model.DNSServer{Tag: "a", Type: "https", Server: "1.1.1.1", Detour: "awg-a", Enabled: true},
		model.DNSServer{Tag: "a_bk", Type: "tls", Server: "9.9.9.9", Enabled: true},
		model.DNSServer{Tag: "b", Type: "https", Server: "8.8.8.8", Detour: "awg-a", Enabled: true})
	if got := askedWithoutTunnel(p); got != nil {
		t.Errorf("without the forward: %v", got)
	}
	p.DNS.ServeClients, p.DNS.ForwardRouter = true, true
	if got := askedWithoutTunnel(p); !slices.Equal(got, []string{"a"}) {
		t.Errorf("got %v, want the default server alone: its backup has no tunnel, the third is not asked", got)
	}
	p.Groups[0].KillSwitch = true
	if got := askedWithoutTunnel(p); got != nil {
		t.Errorf("behind a kill switch: %v", got)
	}
}

// A daemon that was killed left dnsmasq pointed here. The next one neither restarts dnsmasq for it nor
// forgets it.
func TestRouterDNSOfAKilledDaemon(t *testing.T) {
	r := newRouterDNSRig(t, forwarded)
	file := filepath.Join(r.dir, routerDNSFile.conf)
	if err := os.WriteFile(file, []byte(routerDNSContent(r.s.cfg.Ports.DNS, true)), 0o644); err != nil {
		t.Fatal(err)
	}
	r.s.reconcileRouterDNS(context.Background())
	r.want(t, "taken over", true, 0)

	r = newRouterDNSRig(t, model.DNSSettings{})
	file = filepath.Join(r.dir, routerDNSFile.conf)
	if err := os.WriteFile(file, []byte(routerDNSContent(r.s.cfg.Ports.DNS, false)), 0o644); err != nil {
		t.Fatal(err)
	}
	r.s.reconcileNativeResolver(context.Background())
	r.want(t, "no longer wanted", false, 1)
}

// A server typed in LuCI saw the home's names next to WayHop's resolver: dnsmasq asks all it has now and then.
// The line for every name goes ahead of it, where dnsmasq knows such lines.
func TestRouterDNSGoesAheadOfOtherServers(t *testing.T) {
	r := newRouterDNSRig(t, forwarded)
	r.s.reconcileRouterDNS(context.Background())
	if f := r.file(); !strings.Contains(f, "\nserver=/*a/*b/") || !strings.Contains(f, "/*z/*0/") || !strings.Contains(f, "/*9/127.0.0.1#") {
		t.Fatalf("no line for every name:\n%s", f)
	}
	r = newRouterDNSRig(t, forwarded)
	fastDNSVersion = func(context.Context) (string, error) { return "Dnsmasq version 2.85  Copyright", nil }
	r.s.reconcileRouterDNS(context.Background())
	if f := r.file(); f != routerDNSContent(r.s.cfg.Ports.DNS, false) {
		t.Fatalf("a dnsmasq that does not know such a line got it:\n%s", f)
	}
	r.again()
	if r.restarts != 1 || !r.s.routerDNSStatus().On {
		t.Fatalf("%d restarts, %+v", r.restarts, r.s.routerDNSStatus())
	}
}

// The DNS page and the Review read dnsmasq as it runs, which its settings do not show.
func TestWithOpenWrtForward(t *testing.T) {
	version, banner := fastDNSVersion, ""
	t.Cleanup(func() { fastDNSVersion = version })
	fastDNSVersion = func(context.Context) (string, error) { return banner, nil }
	for _, dhcp := range []string{
		"dhcp.cfg01411c=dnsmasq\ndhcp.cfg01411c.noresolv='0'\ndhcp.cfg01411c.server='/lan.example/192.0.2.5' '192.0.2.9'\ndhcp.lan=dhcp",
		"dhcp.@dnsmasq[0].server='/lan.example/192.0.2.5' '192.0.2.9'",
	} {
		run := withRouterDNS(func(string, ...string) (string, error) { return dhcp, nil }, 5353)
		banner = "Dnsmasq version 2.90  Copyright (c)"
		if out, _ := run("uci", "show", "dhcp"); strings.Contains(out, "192.0.2.9") || !strings.Contains(out, "'/lan.example/192.0.2.5'") {
			t.Errorf("a server that is not asked is shown, or the one for a domain is not:\n%s", out)
		}
		banner = "Dnsmasq version 2.85  Copyright (c)"
		out, _ := run("uci", "show", "dhcp")
		nd := nativedns.ReadUCI("", out)
		if len(nd.Resolvers) != 2 || nd.Resolvers[0].Address != "127.0.0.1" || nd.Resolvers[0].Port != 5353 || !nd.NoResolv {
			t.Errorf("read as %+v from\n%s", nd, out)
		}
		if got := dnsmasqAlsoAsks(run, 5353); strings.Contains(dhcp, "=dnsmasq") && !slices.Equal(got, []string{"192.0.2.9"}) {
			t.Errorf("also asks %v, want the operator's own server", got)
		}
		if raw, _ := run("uci", "set", "dhcp.x=y"); raw != dhcp {
			t.Error("a write was touched")
		}
	}
}

func TestHouseFallback(t *testing.T) {
	secure := model.DNSServer{Tag: "dns_secure", Type: "https", Server: "1.1.1.1", Detour: "awg-a", Enabled: true}
	backup := model.DNSServer{Tag: "dns_secure_bk", Type: "https", Server: "9.9.9.9", Detour: "awg-a", Enabled: true}
	plain := model.DNSServer{Tag: "dns_plain", Type: "udp", Server: "192.0.2.53", Detour: "awg-a", Enabled: true}
	for name, tc := range map[string]struct {
		servers []model.DNSServer
		mut     func(*model.Profile)
		want    string
	}{
		"backup, then without the tunnel": {servers: []model.DNSServer{secure, backup, plain}, want: "9.9.9.9@nwg1 1.1.1.1@ 9.9.9.9@"},
		"no backup":                       {servers: []model.DNSServer{secure, plain}, want: "1.1.1.1@"},
		"not asked for":                   {servers: []model.DNSServer{secure, backup}, mut: func(p *model.Profile) { p.DNS.ForwardRouter = false }},
		"plain text stays in the tunnel":  {servers: []model.DNSServer{plain}},
		"a kill switch on its group": {servers: []model.DNSServer{secure, backup}, mut: func(p *model.Profile) { p.Groups[0].KillSwitch = true },
			want: "9.9.9.9@nwg1"},
		"a list through it that is blocked instead": {servers: []model.DNSServer{secure}, mut: func(p *model.Profile) {
			p.RoutingLists = []model.RoutingList{{ID: "l", Enabled: true, Outbound: "awg-a", Candidates: []string{"grp"}}}
			p.Groups[0].KillSwitch, p.Groups[0].Members = true, []string{"awg-b"}
		}},
		"already without a tunnel": {servers: []model.DNSServer{{Tag: "a", Type: "https", Server: "1.1.1.1", Enabled: true}}},
	} {
		p := nativeResolverTestProfile(tc.servers...)
		p.DNS.ForwardRouter = true
		if tc.mut != nil {
			tc.mut(p)
		}
		ups, _ := nativeResolverUpstreams(p, nativeResolverTestBindings)
		var got []string
		for _, u := range houseFallback(p, ups, nativeResolverTestBindings) {
			got = append(got, u.Addr+"@"+u.Iface)
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: %q, want %q", name, strings.Join(got, " "), tc.want)
		}
	}
	// "direct" in a group is asked last; a kill switch on the group outranks it.
	p := nativeResolverTestProfile(model.DNSServer{Tag: "a", Type: "https", Server: "1.1.1.1", Detour: "grp", Enabled: true})
	p.Groups[0].Members = append(p.Groups[0].Members, model.OutboundDirect)
	ups, _ := nativeResolverUpstreams(p, nativeResolverTestBindings)
	p.Groups[0].KillSwitch = true
	held, _ := nativeResolverUpstreams(p, nativeResolverTestBindings)
	if len(ups) != 3 || ups[2].Iface != "" || len(held) != 2 {
		t.Errorf("a group that ends in direct: %+v; with a kill switch: %+v", ups, held)
	}
}

// The secure defaults on a router without a core are for the home's devices, or for nobody.
func TestSecureDNSServesTheHomeWithoutACore(t *testing.T) {
	s, _, _ := owRoutingDNSServer(t, nil, false)
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.cfg.RoutingMode = "fast"
	if d := s.secureDNS(&model.Profile{}); !d.ServeClients || !d.ForwardRouter {
		t.Fatalf("without a core: %+v", d)
	}
	s.cfg.RoutingMode = "hybrid"
	if d := s.secureDNS(&model.Profile{}); d.ServeClients || d.ForwardRouter {
		t.Fatalf("with a core: %+v", d)
	}
	prof := model.Profile{DNS: &model.DNSSettings{Enabled: true}}
	if got := s.dnsReviewFindings(config.Config{}, &prof, false); len(got) != 1 || got[0].ID != "dns.nobody_asks" {
		t.Fatalf("findings = %v", got)
	}
	prof.DNS.ServeClients = true
	if got := s.dnsReviewFindings(config.Config{}, &prof, false); len(got) != 0 {
		t.Fatalf("answering devices: %v", got)
	}
}

// The resolver answered the usual name from its cache for as long as it kept it, with every server behind it
// silent: the home had no DNS, Diagnostics said that it works, and dnsmasq was not let go.
func TestRouterDNSAsksPastTheCache(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	upstream, seen := make(chan bool, 1), map[string]bool{}
	upstream <- true
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			name, up := string(buf[12:n]), <-upstream
			upstream <- up
			buf[2], buf[3] = 0x81, 0x80
			if up {
				seen[name] = true
			} else if !seen[name] {
				buf[3] = 0x82
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	if err := routerDNSAsk(t.Context(), port); err != nil {
		t.Fatalf("a resolver whose servers answer: %v", err)
	}
	<-upstream
	upstream <- false
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if routerDNSAsk(ctx, port) == nil {
		t.Error("a cached answer passed for servers that are silent")
	}
}
