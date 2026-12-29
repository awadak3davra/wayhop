package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/nativedns"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// routerdns.go points OpenWrt's dnsmasq at WayHop's resolver (dns.forward_router), so that switching
// "answer clients" on is enough for the home's devices: before, the operator had to type the address in
// LuCI and turn "ignore resolv file" on.
//
// The forward is two lines in dnsmasq's conf-dir, in RAM, never in /etc/config/dhcp. That is what keeps a
// household from being left without names:
//
//   - after a reboot dnsmasq asks the provider's servers until WayHop is up and its resolver has answered
//     once. A router without a clock battery starts in the past, no TLS certificate is valid then, and an
//     encrypted resolver asked for the time server's name would never let the clock be set;
//   - a firmware upgrade that keeps the settings and drops WayHop keeps nothing of this;
//   - a stopped daemon, routing switched off, or an applied configuration that no longer serves clients
//     takes the lines away, and dnsmasq is back on its own servers.
//
// A forward the operator typed in LuCI stays the operator's (routingswitchdns.go).

const (
	// routerDNSLook is how often a forward in force is checked: its files, and dnsmasq's conf-dirs.
	routerDNSLook = 30 * time.Second
	// routerDNSAskRetry is the gap between two questions to a resolver that does not answer yet, and
	// routerDNSRetry the first one after a dnsmasq that did not take the forward: that cost the home a
	// restart of its DNS, so it doubles up to routerDNSRetryMax.
	routerDNSAskRetry = 10 * time.Second
	routerDNSRetry    = time.Minute
	routerDNSRetryMax = time.Hour
	// routerDNSGrace is how long the core may be gone (a restart of it) before dnsmasq lets go.
	routerDNSGrace = 15 * time.Second
	// routerDNSMisses is how many looks in a row may find the resolver silent (reconcileRouterDNS).
	routerDNSMisses = 2
	// routerDNSStop bounds taking the forward away when the daemon stops (term_timeout is 20 s).
	routerDNSStop = 8 * time.Second
)

// routerDNSFile is the forward's file: its name in a conf-dir, and in RAM where that dir is on flash.
var routerDNSFile = dnsmasqFile{conf: "wayhop-dns.conf", ext: ".wayhop-dns", ram: "forward.wayhop-dns",
	what: "WayHop's resolver: the forward lives in RAM (generated; removed with it)"}

// routerDNSAsk asks the resolver on port something its cache does not hold, and an answer of any kind will do.
var routerDNSAsk = func(ctx context.Context, port int) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return nativedns.ProbeUpstreams(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

// routerDNSRuntime is the forward this process keeps, or why it does not.
type routerDNSRuntime struct {
	mu      sync.Mutex
	looked  bool          // the files a former process left were read
	port    int           // the port dnsmasq is pointed at; 0 = it is not
	dirs    []string      // where the file was written
	err     string        // why a wanted forward is not in force
	key     string        // the port and revision err and the pause belong to
	at      time.Time     // the last look at a forward in force
	misses  int           // looks in a row that found the resolver silent
	gone    time.Time     // since when nothing holds the resolver's port
	retryAt time.Time     // no attempt before this
	wait    time.Duration // the pause that ends there
}

// routerDNSWant is the forward the plane the router runs asks for.
type routerDNSWant struct {
	port   int    // 0 = none
	key    string // names the plane
	strict bool   // encrypted servers only: dnsmasq's own, the provider's, are no stand-in
}

// routerDNSContent is the forward's file. dnsmasq asks every general server it has now and then, so one typed
// in LuCI went on seeing the home's names in the clear. alone adds a line that is ahead of all of them: a
// server for the names that end in any letter or digit. One for a domain (split DNS, /lan/) is longer, and
// stays ahead of ours.
func routerDNSContent(port int, alone bool) string {
	at := "127.0.0.1#" + strconv.Itoa(port) + "\n"
	every := ""
	if alone {
		every = "server=/*" + strings.Join(strings.Split("abcdefghijklmnopqrstuvwxyz0123456789", ""), "/*") + "/" + at
	}
	return "# WayHop: names are asked of its own resolver (generated; removed with it)\nno-resolv\n" + every + "server=" + at
}

// routerDNSAlone is whether this router's dnsmasq knows such names (2.86). An older one asks its own servers
// too, and Review says so.
func routerDNSAlone(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := fastDNSVersion(ctx)
	return err == nil && pbr.DnsmasqHasWildcards(out)
}

// routerDNSPort is the port a configuration wants dnsmasq pointed at, 0 for none.
func routerDNSPort(plat platform.Platform, cfg config.Config, prof model.Profile) int {
	if plat != platform.OpenWrt || cfg.Demo || prof.DNS == nil || !prof.DNS.ForwardRouter {
		return 0
	}
	return servedDNSPort(cfg, prof)
}

// routerDNSWanted is what the plane the router runs asks for; nothing with routing switched off.
func (s *Server) routerDNSWanted() routerDNSWant {
	if s.config().Demo || s.routingIsOff() {
		return routerDNSWant{}
	}
	base := s.supervisedBaseline()
	if base == nil || base.Desired == nil {
		return routerDNSWant{}
	}
	prof := base.Desired.Profile
	if base.form != nil {
		prof = *base.form
	}
	port := routerDNSPort(s.detectedPlatform(), base.Desired.Config, prof)
	if port == 0 {
		return routerDNSWant{}
	}
	return routerDNSWant{port: port, key: strconv.Itoa(port) + " " + base.Rev + " " + strconv.FormatInt(base.At, 10), strict: prof.DNS.LeakProof}
}

// routerDNSServed reports whether something of WayHop's holds the resolver's port: its own resolver on a
// plan without a core, the core otherwise. One that is up and cannot reach its servers still does: with
// the Internet gone dnsmasq's own servers are no better.
func (s *Server) routerDNSServed() bool {
	if !s.coreFreeDatapath() {
		return s.singbox != nil && s.singbox.Running()
	}
	r := &s.nativeResolver
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.srv != nil
}

// reconcileRouterDNS makes dnsmasq's forward the one the applied plane wants. Called by the resolver's loop
// after the resolver itself and without applyMu: a question to a silent resolver takes seconds, and an
// Apply must not wait for it. What touches dnsmasq takes the lock.
//
// A forward in force stays while its resolver cannot reach its servers and only encrypted ones are allowed.
// Without that rule dnsmasq goes back to its own until the resolver answers again.
func (s *Server) reconcileRouterDNS(ctx context.Context) {
	want := s.routerDNSWanted()
	if want.port == 0 {
		return // the loop has taken it away
	}
	served, r, now := s.routerDNSServed(), &s.routerDNS, time.Now()
	r.adopt()
	r.mu.Lock()
	if r.key != want.key {
		r.key, r.err, r.retryAt, r.wait, r.misses = want.key, "", time.Time{}, 0, 0
	}
	switch {
	case served:
		r.gone = time.Time{}
	case r.gone.IsZero():
		r.gone = now
	}
	in, gone := r.port == want.port, !served && now.Sub(r.gone) >= routerDNSGrace
	idle := now.Before(r.retryAt) || (in && now.Sub(r.at) < routerDNSLook) || (!served && !in)
	r.mu.Unlock()
	if in && gone {
		s.withApplyLock(want, func() { s.letGoRouterDNS(ctx, errors.New("WayHop's resolver is not running")) })
		return
	}
	if idle || !served {
		return
	}
	inPlace := in && s.routerDNSInPlace(want.port)
	if !inPlace || !want.strict {
		if err := routerDNSAsk(ctx, want.port); err != nil {
			if ctx.Err() != nil {
				return
			}
			err = fmt.Errorf("WayHop's resolver does not answer: %w", err)
			r.mu.Lock()
			r.at = now
			r.misses++
			out := in && r.misses >= routerDNSMisses
			r.mu.Unlock()
			if out {
				s.withApplyLock(want, func() { s.letGoRouterDNS(ctx, err) })
			} else if !in {
				r.failed(err, false)
			}
			return
		}
	}
	r.mu.Lock()
	r.at, r.misses = now, 0
	r.mu.Unlock()
	if !inPlace {
		s.withApplyLock(want, func() {
			if err, disturbed := s.bringRouterDNS(ctx, want.port); err != nil {
				r.failed(err, disturbed)
			}
		})
	}
}

// withApplyLock runs do under applyMu when it is free and the plane is still the one want came from; the
// loop is back in seconds otherwise.
func (s *Server) withApplyLock(want routerDNSWant, do func()) {
	if !s.applyMu.TryLock() {
		return
	}
	defer s.applyMu.Unlock()
	if s.routerDNSWanted() == want {
		do()
	}
}

// letGoRouterDNS puts dnsmasq back on its own servers for as long as why holds.
func (s *Server) letGoRouterDNS(ctx context.Context, why error) {
	r := &s.routerDNS
	r.mu.Lock()
	dirs := r.dirs
	r.mu.Unlock()
	if err := s.takeRouterDNS(ctx, dirs); err != nil {
		why = fmt.Errorf("%w; %v", why, err)
	}
	r.failed(why, false)
}

// failed notes why a wanted forward is not in force, and when to try again.
func (r *routerDNSRuntime) failed(err error, disturbed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != err.Error() {
		log.Printf("router DNS: dnsmasq asks its own servers: %v", err)
	}
	r.err = err.Error()
	switch {
	case !disturbed:
		r.wait = routerDNSAskRetry
	case r.wait < routerDNSRetry:
		r.wait = routerDNSRetry
	case r.wait < routerDNSRetryMax/2:
		r.wait *= 2
	default:
		r.wait = routerDNSRetryMax
	}
	r.retryAt = time.Now().Add(r.wait)
}

// adopt reads what a former process left: a daemon that was killed left dnsmasq pointed here, and the new
// one goes on from there without a restart of the home's DNS.
func (r *routerDNSRuntime) adopt() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.looked {
		return
	}
	r.looked = true
	dirs := fastDNSConfDirs()
	for _, dir := range dirs {
		if b, err := os.ReadFile(routerDNSFile.in(dir)); err == nil {
			_, port, _ := strings.Cut(string(b), "\nserver=127.0.0.1#") // the last line of either form
			r.port, _ = strconv.Atoi(strings.TrimSpace(port))
			if r.port == 0 {
				r.port = -1 // ours and unreadable: written anew, or taken away
			}
			r.dirs = dirs
			return
		}
	}
}

// routerDNSInPlace reports whether every conf-dir of the running dnsmasq has the forward to port.
func (s *Server) routerDNSInPlace(port int) bool {
	dirs := fastDNSConfDirs()
	for _, dir := range dirs {
		if b, err := os.ReadFile(routerDNSFile.in(dir)); err != nil || (string(b) != routerDNSContent(port, true) && string(b) != routerDNSContent(port, false)) {
			return false
		}
	}
	return len(dirs) > 0
}

// bringRouterDNS points dnsmasq at port, where the resolver has just answered, and asks dnsmasq after its
// restart: when names do not resolve through it the forward goes and dnsmasq is back on its own servers.
// disturbed says dnsmasq was restarted for nothing. Caller holds applyMu.
func (s *Server) bringRouterDNS(ctx context.Context, port int) (err error, disturbed bool) {
	if why := fastDNSResolverProblem(ctx); why != "" {
		return errors.New(why), false
	}
	r := &s.routerDNS
	r.mu.Lock()
	prev := r.dirs
	r.mu.Unlock()
	dirs := fastDNSConfDirs()
	changed, errs := routerDNSFile.write(routerDNSContent(port, routerDNSAlone(ctx)), dirs, prev)
	canary := s.fastSnippetInForce()
	if len(errs) == 0 && changed {
		if err = fastDNSRestartVerified(ctx, canary, true); err != nil {
			err = fmt.Errorf("names did not resolve through WayHop's resolver: %w", err)
		}
	} else if len(errs) > 0 {
		err = errors.New(strings.Join(errs, "; "))
	}
	if err == nil {
		r.mu.Lock()
		r.port, r.dirs, r.err, r.at, r.wait, r.retryAt = port, dirs, "", time.Now(), 0, time.Time{}
		r.mu.Unlock()
		if changed {
			log.Printf("router DNS: dnsmasq asks WayHop's resolver (127.0.0.1#%d) for every name", port)
		}
		return nil, false
	}
	if back := s.takeRouterDNS(ctx, dirs, prev); back != nil {
		err = fmt.Errorf("%w; %v", err, back)
	}
	return err, true
}

// takeRouterDNS removes the forward from dirs and restarts dnsmasq when it was there.
func (s *Server) takeRouterDNS(ctx context.Context, dirs ...[]string) error {
	var all []string
	for _, d := range dirs {
		all = append(all, d...)
	}
	changed, errs := routerDNSFile.write("", nil, append(all, fastDNSConfDirs()...))
	r := &s.routerDNS
	r.mu.Lock()
	r.port = 0
	if len(errs) > 0 {
		r.port = -1 // still there: tried again
	}
	r.mu.Unlock()
	if changed {
		if err := fastDNSRestartVerified(ctx, s.fastSnippetInForce(), false); err != nil {
			s.oweRestartIfSilent(ctx)
			errs = append(errs, "dnsmasq restart: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("the forward to WayHop's resolver was not taken from dnsmasq: %s", strings.Join(errs, "; "))
	}
	return nil
}

// dropRouterDNS puts dnsmasq back on its own servers when WayHop pointed it at its resolver.
func (s *Server) dropRouterDNS(ctx context.Context) error {
	r := &s.routerDNS
	r.adopt()
	r.mu.Lock()
	in, dirs := r.port != 0, r.dirs
	r.err, r.key, r.gone = "", "", time.Time{}
	r.mu.Unlock()
	if !in {
		return nil
	}
	if err := s.takeRouterDNS(ctx, dirs); err != nil {
		return err
	}
	log.Printf("router DNS: dnsmasq asks its own servers again")
	return nil
}

// StopRouterDNS takes the forward away before the daemon ends: nobody would answer on its port.
func (s *Server) StopRouterDNS() {
	if s.config().Demo || s.detectedPlatform() != platform.OpenWrt {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), routerDNSStop)
	defer cancel()
	if err := s.dropRouterDNS(ctx); err != nil {
		log.Printf("router DNS: %v", err)
	}
}

// fastSnippetInForce is whether dnsmasq runs with the fast path's snippet, whose own name it must answer.
func (s *Server) fastSnippetInForce() bool {
	s.fastDNS.mu.Lock()
	defer s.fastDNS.mu.Unlock()
	return s.fastDNS.snippet != ""
}

// routerDNSView is what the DNS page shows of the forward.
type routerDNSView struct {
	Wanted bool   `json:"wanted"`          // the applied configuration asks for it
	On     bool   `json:"on"`              // dnsmasq is pointed at WayHop's resolver
	Error  string `json:"error,omitempty"` // why it is not, though wanted
	// The saved profile's servers behind a tunnel that are asked without it while it is down.
	WithoutTunnel []string `json:"without_tunnel,omitempty"`
}

// askedWithoutTunnel names the servers of p that houseFallback asks directly.
func askedWithoutTunnel(p *model.Profile) (tags []string) {
	if p.DNS == nil || !p.DNS.Enabled || !p.DNS.ServeClients || !p.DNS.ForwardRouter {
		return nil
	}
	for _, sv := range houseServers(p) {
		if d := strings.TrimSpace(sv.Detour); d != "" && d != model.OutboundDirect && mayGoDirect(p, sv) {
			tags = append(tags, sv.Tag)
		}
	}
	return tags
}

func (s *Server) routerDNSStatus() routerDNSView {
	want := s.routerDNSWanted()
	r := &s.routerDNS
	r.mu.Lock()
	defer r.mu.Unlock()
	return routerDNSView{Wanted: want.port > 0, On: r.port > 0, Error: r.err}
}

// dnsReadRunner is dnsRunner for reading what dnsmasq really asks: its settings do not show the forward
// WayHop keeps in RAM.
func (s *Server) dnsReadRunner() nativedns.Runner {
	run := s.dnsRunner()
	r := &s.routerDNS
	r.mu.Lock()
	port := r.port
	r.mu.Unlock()
	if port <= 0 {
		return run
	}
	return withRouterDNS(run, port)
}

// withRouterDNS is run with dnsmasq's settings read as they are with the forward to port in force.
func withRouterDNS(run nativedns.Runner, port int) nativedns.Runner {
	return func(name string, args ...string) (string, error) {
		out, err := run(name, args...)
		if err == nil && name == "uci" && len(args) > 0 && args[len(args)-1] == "dhcp" && strings.Contains(strings.Join(args, " "), "show") {
			out = nativedns.WithOpenWrtForward(out, port, func() bool { return routerDNSAlone(context.Background()) })
		}
		return out, err
	}
}

// --- a file of WayHop's in dnsmasq's conf-dirs ------------------------------------------------

// dnsmasqFile is one file WayHop owns in each dnsmasq conf-dir: conf is its name there, ram its name in
// fastDNSRAMDir when the conf-dir is on flash, ext the ending only such files have (dnsmasq keeps its pid
// file in that dir too), and what says in the pointer left on flash whose it is.
type dnsmasqFile struct{ conf, ram, ext, what string }

// in is where the file's content is for a conf-dir.
func (f dnsmasqFile) in(dir string) string {
	if fastDNSIsRAM(dir) {
		return filepath.Join(dir, f.conf)
	}
	return filepath.Join(fastDNSRAMDir, f.ram)
}
