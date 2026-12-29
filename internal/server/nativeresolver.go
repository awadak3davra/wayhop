package server

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"wayhop/internal/dnsfwd"
	"wayhop/internal/generator"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/netdiag"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// nativeresolver.go runs WayHop's own DNS forwarder (internal/dnsfwd) for the profile's DNS plane on
// a plan that runs no proxy core. Without it the DNS plane alone kept sing-box running on KeeneticOS
// in routing mode "fast": its DoH resolvers were the core's, and nothing else of the core was used.
//
// It runs when the DNS plane serves clients (dns.serve_clients): it then answers on 127.0.0.1 at
// ports.dns, where the core's DNS inbound would have, and the DNS page's "WayHop's encrypted
// resolver" row in dnsmasq's chain reaches it unchanged. Without serve_clients the plane's resolvers
// had one consumer, the core itself, and a plan without a core has none.
//
// Everything it reads comes from the APPLIED revision, never the live config: a setting saved and not
// applied must not move or stop the resolver the running plan relies on. The port is shared with the
// core's DNS inbound, so the Apply executor stops the forwarder before it starts a core
// (applyexec.go), and the loop leaves the forwarder alone while an Apply holds applyMu.

// nativeResolverTick is how often the loop compares the wanted forwarder with the running one; a
// recorded Apply also wakes it at once (kickNativeResolver).
const nativeResolverTick = 3 * time.Second

// maxNativeResolverUpstreams bounds the expanded list (a group detour adds one row per member).
const maxNativeResolverUpstreams = 16

// nativeResolverRuntime is the forwarder this process runs and why.
type nativeResolverRuntime struct {
	mu      sync.Mutex
	srv     *dnsfwd.Server
	key     string // the config the running forwarder was built from
	err     string // why the wanted forwarder could not start
	since   time.Time
	skipped []string // what the forwarder could not carry, in words
	kick    chan struct{}
	once    sync.Once
}

func (r *nativeResolverRuntime) kickChan() chan struct{} {
	r.once.Do(func() { r.kick = make(chan struct{}, 1) })
	return r.kick
}

// kickNativeResolver asks the loop to reconcile now. Never blocks.
func (s *Server) kickNativeResolver() {
	select {
	case s.nativeResolver.kickChan() <- struct{}{}:
	default:
	}
}

// nativeResolverUpstreams is the forwarder's upstream list: the DNS plane's default server, the one
// the core sent every client query to (there are no per-name rules on a core-free plan). A detour to
// an endpoint binds to the device the applied plan runs it on; a detour to a group adds one row per
// member, in member order, so a dead member is passed over by the forwarder's own fallback and the
// queries never leave by another resolver. A detour without a device leaves the list empty rather
// than sending the queries by the WAN. skipped says why when nothing could be built.
func nativeResolverUpstreams(p *model.Profile, bindings map[string]string) (ups []dnsfwd.Upstream, skipped []string) {
	if p == nil || p.DNS == nil || !p.DNS.Enabled {
		return nil, nil
	}
	s := p.DNS.DefaultServer(false)
	if s == nil {
		return nil, []string{"the DNS plane has no enabled server"}
	}
	tag := s.Tag
	if tag == "" {
		tag = s.Type
	}
	typ := strings.ToLower(strings.TrimSpace(s.Type))
	if !keenetic.NativeResolverSpeaks(typ) {
		return nil, []string{tag + ": type " + typ + " is not spoken by WayHop's resolver"}
	}
	host := strings.TrimSpace(s.Server)
	if !isIPLiteral(host) {
		return nil, []string{tag + ": the server is a hostname"}
	}
	addr := host
	if s.ServerPort > 0 {
		addr = net.JoinHostPort(host, strconv.Itoa(s.ServerPort))
	}
	base := dnsfwd.Upstream{Tag: tag, Type: typ, Addr: addr, SNI: strings.TrimSpace(s.SNI), Path: strings.TrimSpace(s.Path)}
	if (typ == "https" || typ == "tls") && base.SNI == "" {
		// A resolver reached by address presents a certificate for that address (Cloudflare and
		// Quad9 do); naming it keeps verification on.
		base.SNI = host
	}
	ifaces, ok := nativeResolverIfaces(p, strings.TrimSpace(s.Detour), bindings)
	if !ok {
		return nil, []string{tag + ": its detour has no interface in the applied plan"}
	}
	for _, iface := range ifaces {
		u := base
		u.Iface = iface
		if iface != "" && len(ifaces) > 1 {
			u.Tag = tag + "@" + iface
		}
		if len(ups) == maxNativeResolverUpstreams {
			skipped = append(skipped, u.Tag+": more than "+strconv.Itoa(maxNativeResolverUpstreams)+" upstreams")
			continue
		}
		ups = append(ups, u)
	}
	return ups, skipped
}

// houseFallback is who the resolver asks when its default server does not answer, for a home whose every
// name comes here because WayHop pointed dnsmasq at it (dns.forward_router): with one server behind one
// tunnel, that tunnel going down took the names of the whole house with it, those of sites that need no
// tunnel too. First the server's own backup ("<tag>_bk", which the secure defaults bring), then both
// without the tunnel, encrypted servers only: the provider sees that a resolver is asked, not what. Not
// without the tunnel when a kill switch stands behind it.
func houseFallback(p *model.Profile, ups []dnsfwd.Upstream, bindings map[string]string) []dnsfwd.Upstream {
	def := p.DNS.DefaultServer(false)
	if !p.DNS.ForwardRouter || def == nil {
		return nil
	}
	var out []dnsfwd.Upstream
	ask := func(sv model.DNSServer, suffix string) {
		one := *p
		one.DNS = &model.DNSSettings{Enabled: true, Servers: []model.DNSServer{sv}}
		rows, _ := nativeResolverUpstreams(&one, bindings)
		for _, u := range rows {
			if !slices.ContainsFunc(slices.Concat(ups, out), func(h dnsfwd.Upstream) bool {
				return h.Type == u.Type && h.Addr == u.Addr && h.Iface == u.Iface && h.Path == u.Path
			}) {
				u.Tag += suffix
				out = append(out, u)
			}
		}
	}
	for _, sv := range houseServers(p) {
		ask(sv, "")
	}
	for _, sv := range houseServers(p) {
		if mayGoDirect(p, sv) {
			sv.Detour = ""
			ask(sv, "@direct")
		}
	}
	if room := max(0, maxNativeResolverUpstreams-len(ups)); len(out) > room {
		out = out[:room]
	}
	return out
}

// houseServers are the default server and its own backup.
func houseServers(p *model.Profile) []model.DNSServer {
	def := p.DNS.DefaultServer(false)
	if def == nil {
		return nil
	}
	servers := []model.DNSServer{*def}
	for _, sv := range p.DNS.Servers {
		if sv.Enabled && def.Tag != "" && sv.Tag == def.Tag+"_bk" && model.IsEncryptedDNSType(strings.ToLower(strings.TrimSpace(sv.Type))) {
			servers = append(servers, sv)
		}
	}
	return servers
}

// mayGoDirect reports whether sv may be asked without its tunnel.
func mayGoDirect(p *model.Profile, sv model.DNSServer) bool {
	return model.IsEncryptedDNSType(strings.ToLower(strings.TrimSpace(sv.Type))) && !detourHeld(p, sv.Detour)
}

// detourHeld reports a kill switch on what goes through detour: on the group itself, on a group it is a
// member of, or on a list sent to it.
func detourHeld(p *model.Profile, detour string) bool {
	for i := range p.Groups {
		if g := &p.Groups[i]; g.KillSwitch && (g.ID == detour || slices.Contains(g.Members, detour)) {
			return true
		}
	}
	return slices.ContainsFunc(p.RoutingLists, func(rl model.RoutingList) bool {
		return rl.Enabled && rl.Outbound == detour && model.EffectiveAllDown(p, rl) == model.OnAllDownBlock
	})
}

// ownNamesUpstream is an encrypted server of the plane asked without a tunnel, for the names of the
// profile's own connections only; nil when none is needed or none can be asked so. dnsmasq passes every
// question to this forwarder, the router's own included: with all of ups behind a tunnel, the tunnel's
// server was looked up through the tunnel it is needed for, and after a restart the house had neither.
// The core's DNS block has the same exception (generator's tunnelNamesResolver). ups stay behind it, for
// a provider that refuses the direct connection while a tunnel is up.
func ownNamesUpstream(p *model.Profile, ups []dnsfwd.Upstream) []dnsfwd.Upstream {
	names := generator.TunnelNames(p)
	if len(names) == 0 || slices.ContainsFunc(ups, func(u dnsfwd.Upstream) bool { return u.Iface == "" }) {
		return nil
	}
	servers := p.DNS.Servers
	if def := p.DNS.DefaultServer(false); def != nil {
		servers = append([]model.DNSServer{*def}, servers...)
	}
	for _, sv := range servers {
		if !sv.Enabled || !model.IsEncryptedDNSType(strings.ToLower(strings.TrimSpace(sv.Type))) {
			continue
		}
		sv.Detour = ""
		one := model.Profile{DNS: &model.DNSSettings{Enabled: true, Servers: []model.DNSServer{sv}}}
		if direct, _ := nativeResolverUpstreams(&one, nil); len(direct) == 1 {
			direct[0].Tag, direct[0].Names = "wayhop-direct", names
			return direct
		}
	}
	return nil
}

// nativeResolverIfaces is the device list a detour binds to: [""] for direct, the endpoint's device,
// or each member's device for a group. ok is false when nothing in it has a device.
func nativeResolverIfaces(p *model.Profile, detour string, bindings map[string]string) ([]string, bool) {
	if detour == "" || detour == model.OutboundDirect {
		return []string{""}, true
	}
	device := func(id string) string {
		if dev := bindings[id]; dev != "" {
			return dev
		}
		if e := p.EndpointByID(id); e != nil && e.Enabled && e.IsExternal() {
			return pbr.KernelIface(e)
		}
		return ""
	}
	if e := p.EndpointByID(detour); e != nil {
		dev := device(e.ID)
		return []string{dev}, dev != ""
	}
	if g := p.GroupByID(detour); g != nil {
		var out []string
		for _, m := range g.Members {
			// "direct" in a group is its own last word: with every tunnel down the server is asked over the
			// WAN. A kill switch on the group outranks it.
			if m == model.OutboundDirect && !g.KillSwitch {
				out = append(out, "")
			} else if dev := device(m); dev != "" {
				out = append(out, dev)
			}
		}
		return out, len(out) > 0
	}
	return nil, false
}

// nativeResolverWantedFor is the forwarder config the applied revision calls for, with its identity, or
// ok false when none should run: not KeeneticOS or OpenWrt, routing switched off, the setting off in
// that revision, a plan that runs a core, a DNS plane that does not serve clients, or a default server
// it cannot carry. evenOff leaves the routing switch out, for switching on before it is cleared. rev
// is a revision just executed and not yet in the record (switching routing on by an Apply); nil reads
// the record.
func (s *Server) nativeResolverWantedFor(rev *appliedRevision, evenOff bool) (cfg dnsfwd.Config, key string, skipped []string, ok bool) {
	free := s.coreFreeDatapath()
	if evenOff {
		free = !s.config().Demo && s.coreFreeBaseline()
	}
	base := s.supervisedBaseline() // the plane the router runs, as coreFreeDatapath reads it
	if rev != nil {
		base = rev
		free = !s.config().Demo && rev.Materialization.known() && rev.Materialization.Core.Action == ExecutionEnsureAbsent
	}
	plat := s.detectedPlatform()
	if (plat != platform.Keenetic && plat != platform.OpenWrt) || !free {
		return dnsfwd.Config{}, "", nil, false
	}
	if base == nil || base.Desired == nil {
		return dnsfwd.Config{}, "", nil, false
	}
	applied := base.Desired.Config
	prof := base.Desired.Profile
	if base.form != nil {
		prof = *base.form // the core guard's form asks the resolver it kept, not the one that went with the core
	}
	var bindings map[string]string
	switch plat {
	case platform.Keenetic:
		if !keeneticNativeResolver(applied) {
			return dnsfwd.Config{}, "", nil, false
		}
		bindings, _ = s.currentNativeInterfaceBindings()
	case platform.OpenWrt:
		// The same test, with the same bindings, the Apply that made this plan core-free passed
		// (openwrtFastCoreFree): read again from the applied revision, so a setting saved since cannot
		// start or stop it.
		bindings = openwrtResolverBindings(&prof, base.Materialization.nativeTarget())
		if !openwrtNativeDNS(plat, applied, prof, bindings) {
			return dnsfwd.Config{}, "", nil, false
		}
	}
	port := servedDNSPort(applied, prof)
	if port <= 0 {
		return dnsfwd.Config{}, "", nil, false
	}
	ups, skipped := nativeResolverUpstreams(&prof, bindings)
	if len(ups) == 0 {
		return dnsfwd.Config{}, "", skipped, false
	}
	ups = append(ups, houseFallback(&prof, ups, bindings)...)
	ups = append(ownNamesUpstream(&prof, ups), ups...)
	// The plane's address-family strategy is the forwarder's to apply (dnsfwd/strategy.go); a value it
	// does not know is left to the core's validation, and a forwarder without it answers as before.
	cfg = dnsfwd.Config{Listen: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), Upstreams: ups,
		Control: netdiag.BindToDevice, Strategy: nativeResolverStrategy(&prof)}
	raw, _ := json.Marshal(struct {
		Listen    string
		Upstreams []dnsfwd.Upstream
		Strategy  string `json:",omitempty"`
	}{cfg.Listen, ups, cfg.Strategy})
	return cfg, string(raw), skipped, true
}

// nativeResolverStrategy is the DNS plane's strategy as the forwarder takes it.
func nativeResolverStrategy(p *model.Profile) string {
	if p == nil || p.DNS == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(p.DNS.Strategy))
}

// NativeResolverLoop keeps the forwarder matching the applied revision until ctx ends.
func (s *Server) NativeResolverLoop(ctx context.Context) {
	t := time.NewTicker(nativeResolverTick)
	defer t.Stop()
	defer s.stopNativeResolver()
	kick := s.nativeResolver.kickChan()
	for {
		s.reconcileNativeResolver(ctx)
		if s.detectedPlatform() == platform.OpenWrt {
			s.reconcileRouterDNS(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
		}
	}
}

// reconcileNativeResolver starts, restarts or stops the forwarder so it matches nativeResolverWantedFor.
// An Apply in progress owns the port (it may be starting a core on it), so a tick that finds applyMu
// held does nothing; the Apply's record kicks the loop when it is done.
func (s *Server) reconcileNativeResolver(ctx context.Context) {
	if !s.applyMu.TryLock() {
		return
	}
	defer s.applyMu.Unlock()
	if s.detectedPlatform() == platform.OpenWrt && s.routerDNSWanted().port == 0 {
		// dnsmasq lets go of the resolver before it stops.
		if err := s.dropRouterDNS(ctx); err != nil {
			log.Printf("router DNS: %v", err)
		}
	}
	s.reconcileNativeResolverLocked(false)
}

// reconcileNativeResolverLocked is reconcileNativeResolver's work; caller holds applyMu. evenOff is
// the routing switch's (nativeResolverWantedFor).
func (s *Server) reconcileNativeResolverLocked(evenOff bool) {
	s.reconcileNativeResolverFor(nil, evenOff)
}

// reconcileNativeResolverFor is reconcileNativeResolverLocked for rev (nativeResolverWantedFor).
func (s *Server) reconcileNativeResolverFor(rev *appliedRevision, evenOff bool) {
	cfg, key, skipped, want := s.nativeResolverWantedFor(rev, evenOff)
	r := &s.nativeResolver
	r.mu.Lock()
	r.skipped = skipped
	if want && r.srv != nil && r.key == key {
		r.mu.Unlock()
		return
	}
	old := r.srv
	r.srv, r.key = nil, ""
	if !want {
		r.err = ""
	}
	r.mu.Unlock()
	if old != nil {
		_ = old.Close()
		log.Printf("native resolver: stopped")
	}
	if !want {
		return
	}
	// Not part of the identity above: which answers the hints hear does not change the forwarder.
	cfg.OnAnswer = s.noteRouteHintAnswer
	srv, err := dnsfwd.New(cfg)
	if err == nil {
		err = srv.Start()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		if srv != nil {
			_ = srv.Close()
		}
		if r.err != err.Error() {
			log.Printf("native resolver: cannot start on %s: %v", cfg.Listen, err)
		}
		r.err = err.Error()
		return
	}
	r.srv, r.key, r.err, r.since = srv, key, "", time.Now()
	log.Printf("native resolver: listening on %s with %d upstreams", cfg.Listen, len(cfg.Upstreams))
}

// stopNativeResolver closes the running forwarder, if any.
func (s *Server) stopNativeResolver() {
	r := &s.nativeResolver
	r.mu.Lock()
	old := r.srv
	r.srv, r.key = nil, ""
	r.mu.Unlock()
	if old != nil {
		_ = old.Close()
		log.Printf("native resolver: stopped")
	}
}

// nativeResolverStatus is the forwarder's state for the panel and the DNS page.
func (s *Server) nativeResolverStatus() map[string]any {
	r := &s.nativeResolver
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]any{"running": r.srv != nil}
	if r.err != "" {
		out["error"] = r.err
	}
	if len(r.skipped) > 0 {
		out["skipped"] = append([]string(nil), r.skipped...)
	}
	if r.srv != nil {
		if udp, _ := r.srv.Addr(); udp != nil {
			out["listen"] = udp.String()
		}
		out["since"] = r.since.Unix()
		out["stats"] = r.srv.Stats()
	}
	return out
}
