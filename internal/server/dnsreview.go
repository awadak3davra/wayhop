package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/generator"
	"wayhop/internal/model"
	"wayhop/internal/nativedns"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
	"wayhop/internal/srs"
)

// dnsreview.go is Review's reading of DNS settings that are valid, apply cleanly and leave names
// unanswered at home. Each finding is made only from what the profile and the router's own DNS
// configuration show to be so; what cannot be read is not guessed at.

// dnsReviewFindings are the findings of this file for one desired snapshot.
func (s *Server) dnsReviewFindings(cfg config.Config, prof *model.Profile, coreRuns bool) []PlanFinding {
	if cfg.Demo || prof.DNS == nil || !prof.DNS.Enabled {
		return nil
	}
	// Without a core there are no DNS rules: every question goes to one server (nativeResolverUpstreams).
	// And with the home's devices not answered from it, nobody asks that server anything.
	if !coreRuns {
		if plat := s.detectedPlatform(); prof.DNS.ServeClients || (plat != platform.OpenWrt && plat != platform.Keenetic) {
			return nil
		}
		return []PlanFinding{{ID: "dns.nobody_asks", Setting: "dns.serve_clients", Item: "Answer clients",
			Requested: "off", Effective: "the resolvers are not used", Severity: platform.SeverityDegraded,
			Reason: platform.ReasonBackendNotWired, Blocks: platform.BlocksNothing}}
	}
	out := s.dnsListFindings(cfg, prof)
	out = append(out, s.localLoopFindings(cfg, prof)...)
	out = append(out, s.rebindFindings(cfg, prof)...)
	return append(out, s.resolverLoopFindings(cfg, prof)...)
}

func dnsFinding(id, item, severity, blocks string) PlanFinding {
	return PlanFinding{ID: id, Setting: "dns", Item: item, Severity: severity, Reason: platform.ReasonSavedValueIncompat, Blocks: blocks}
}

// ---- a list the core downloads itself, in a DNS rule ----

const (
	// dnsListWait is how long Review waits for lists it has not read yet; the reading goes on after it.
	dnsListWait = 4 * time.Second
	// dnsListAge is how long an answer stands: the list may change at its source.
	dnsListAge = 24 * time.Hour
	// dnsListMaxBytes bounds one download. Nothing of it is kept.
	dnsListMaxBytes = 32 << 20
)

// listShape is what Review knows of a downloaded rule-set.
type listShape struct {
	source   string
	everyone bool     // a rule of it is addresses alone, so a DNS rule naming the list takes every name
	names    []string // its names, kept only for a core that has to be given them (listnames.go)
	read     time.Time
	tried    time.Time
	busy     chan struct{} // closed when the reading under way ends
}

type listShapes struct {
	mu sync.Mutex
	m  map[string]listShape
}

// dnsRemoteLists are the lists a DNS rule of prof names and the core downloads itself.
func (s *Server) dnsRemoteLists(cfg config.Config, prof *model.Profile) []*model.RoutingList {
	mode := s.routingMode(cfg)
	return generator.DNSRemoteLists(prof, generator.Options{Hybrid: mode == "hybrid" || mode == "fast", FastDNS: s.fastDNSOn(cfg), CoreVersion: s.coreVersion(cfg)})
}

// learnDNSLists reads the lists a DNS rule names and nobody has read yet, for the Review about to be
// shown. Only opening a Review does this, never an Apply: the content goes through once, by the list's
// own download path, and only the answer is kept.
func (s *Server) learnDNSLists(ctx context.Context) {
	cfg := s.config()
	if cfg.Demo || s.store == nil {
		return
	}
	prof := s.store.Profile()
	if prof.DNS == nil || !prof.DNS.Enabled {
		return
	}
	var wait []chan struct{}
	now := time.Now()
	for _, rl := range s.dnsRemoteLists(cfg, &prof) {
		if ch := s.readListShape(*rl, now, false); ch != nil {
			wait = append(wait, ch)
		}
	}
	for _, rl := range generator.NamesNeeded(&prof, s.coreVersion(cfg)) {
		if ch := s.readListShape(*rl, now, true); ch != nil {
			wait = append(wait, ch)
		}
	}
	if len(wait) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, dnsListWait)
	defer cancel()
	for _, ch := range wait {
		select {
		case <-ch:
		case <-ctx.Done():
			return
		}
	}
}

// readListShape starts reading rl unless its answer still stands or it was tried a minute ago. The
// channel closes when the reading ends; nil when there is nothing to wait for.
func (s *Server) readListShape(rl model.RoutingList, now time.Time, names bool) chan struct{} {
	b := &s.dnsLists
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.m[rl.ID]
	if e.source != rl.Source {
		e = listShape{source: rl.Source}
	}
	switch {
	case e.busy != nil:
		return e.busy
	case !e.read.IsZero() && now.Sub(e.read) < dnsListAge && (!names || !e.everyone || e.names != nil), now.Sub(e.tried) < time.Minute:
		return nil
	}
	done := make(chan struct{})
	e.busy, e.tried = done, now
	if b.m == nil {
		b.m = map[string]listShape{}
	}
	b.m[rl.ID] = e
	ctx := s.bgContext()
	s.goBackground(func() {
		ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		everyone, err := s.fetchListShape(ctx, rl)
		var held []string
		if err == nil && everyone && names {
			var set pbr.RemoteSet
			set, err = s.fetchRemoteSet(ctx, rl)
			held = namesToHold(set)
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		defer close(done)
		e := b.m[rl.ID]
		if e.busy != done {
			return // the list has another source by now
		}
		e.busy = nil
		if err != nil {
			// The transport's error quotes the whole address, a token in its query included.
			log.Printf("review: list %q was not read: %s", rl.ID, redactSubscriptionError(err.Error()))
		} else {
			e.everyone, e.names, e.read = everyone, held, time.Now()
		}
		b.m[rl.ID] = e
	})
	return done
}

func (s *Server) fetchListShape(ctx context.Context, rl model.RoutingList) (everyone bool, err error) {
	err = s.fetchVia(ctx, s.feedVia(rl), rl.Source, nil, func(ctx context.Context, client *http.Client) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rl.Source, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		everyone, err = listShapeOf(rl, io.LimitReader(resp.Body, dnsListMaxBytes))
		return err
	})
	return everyone, err
}

// listShapeOf reports a rule-set whose addresses alone answer for every name.
func listShapeOf(rl model.RoutingList, body io.Reader) (bool, error) {
	if fastRemoteFormat(rl) == "source" {
		return sourceTakesEveryName(body)
	}
	rs, err := srs.DecodeLimits(body, srs.Limits{Shape: true})
	if err != nil {
		return false, err
	}
	for _, r := range rs.Rules {
		// One rule with names and addresses takes its names only, and any other matcher (a port, a
		// network) is not met by a DNS question. Logical rules are left alone: not proven either way.
		if !r.Logical && !r.Invert && len(r.IPCIDR) > 0 && len(r.Domain)+len(r.DomainSuffix)+len(r.Others) == 0 {
			return true, nil
		}
	}
	return false, nil
}

// skipJSON passes over one value, token by token: decoded whole, a list of tens of megabytes is held two or
// three times over, on a router with 256. n is the texts a list has directly, or 1 for a text; value is a plain one.
func skipJSON(dec *json.Decoder) (n int, value json.Token, err error) {
	depth := 0
	for {
		t, err := dec.Token()
		if err != nil {
			return 0, nil, err
		}
		switch v := t.(type) {
		case json.Delim:
			if v == '[' || v == '{' {
				depth++
			} else {
				depth--
			}
		case string:
			if depth <= 1 && v != "" {
				n++
			}
		}
		if depth == 0 {
			if _, closed := t.(json.Delim); closed {
				t = nil
			}
			return n, t, nil
		}
	}
}

// addressesAlone reads one rule of a JSON rule-set and reports one that matches by addresses and nothing else.
func addressesAlone(dec *json.Decoder) (bool, error) {
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false, errors.New("not a rule")
	}
	addresses, more := false, false
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return false, err
		}
		n, value, err := skipJSON(dec)
		if err != nil {
			return false, err
		}
		switch k {
		case "ip_cidr":
			addresses = n > 0
		case "domain", "domain_suffix":
			more = more || n > 0
		case "type":
			more = more || value != "" && value != "default"
		case "invert":
			more = more || value == true
		default:
			more = true
		}
	}
	_, err := dec.Token()
	return addresses && !more, err
}

// sourceTakesEveryName is the same question for a JSON rule-set, read rule by rule.
func sourceTakesEveryName(r io.Reader) (bool, error) {
	errShape := errors.New("not a rule-set")
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false, errShape
	}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return false, err
		}
		if k != "rules" {
			if _, _, err := skipJSON(dec); err != nil {
				return false, err
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return false, errShape
		}
		for dec.More() {
			if alone, err := addressesAlone(dec); err != nil || alone {
				return alone && err == nil, err
			}
		}
		_, err = dec.Token() // the list's end: a file cut short says nothing
		return false, err
	}
	return false, nil
}

// dnsListFindings names the lists known to turn their DNS rule into one for every name. Lists WayHop
// fills itself never do (generator/dnsnames.go).
func (s *Server) dnsListFindings(cfg config.Config, prof *model.Profile) []PlanFinding {
	var out []PlanFinding
	for _, rl := range s.dnsRemoteLists(cfg, prof) {
		s.dnsLists.mu.Lock()
		e := s.dnsLists.m[rl.ID]
		s.dnsLists.mu.Unlock()
		if e.source == rl.Source && !e.read.IsZero() && e.everyone {
			out = append(out, dnsFinding("dns.rule.takes_every_name", listName(rl), platform.SeverityDegraded, platform.BlocksFeature))
		}
	}
	return out
}

// ---- names sent to the router's own resolver, which asks WayHop ----

// routerAsksOnlyWayHop reports a router whose dnsmasq forwards to WayHop's port and to nobody else, and
// whose own programs, the core's "local" server among them, ask that dnsmasq.
func (s *Server) routerAsksOnlyWayHop(port int) bool {
	ups := nativedns.ForwarderUpstreams(s.dnsReadRunner())
	for _, u := range ups {
		host, p, _ := strings.Cut(u, "#")
		if a, err := netip.ParseAddr(host); err != nil || !a.IsLoopback() || p != strconv.Itoa(port) {
			return false
		}
	}
	own := 0
	for _, line := range readLines(lookupResolvConf) {
		if w := strings.Fields(line); len(w) > 1 && w[0] == "nameserver" {
			if a, err := netip.ParseAddr(w[1]); err != nil || !a.IsLoopback() {
				return false
			}
			own++
		}
	}
	return len(ups) > 0 && own > 0
}

// localLoopFindings names what the DNS rules send into that circle. OpenWrt only: homeZones does not read
// every file KeeneticOS's dnsmasq keeps a server for one domain in, and would call such a name lost.
func (s *Server) localLoopFindings(cfg config.Config, prof *model.Profile) []PlanFinding {
	port := servedDNSPort(cfg, *prof)
	if port == 0 || s.detectedPlatform() != platform.OpenWrt {
		return nil
	}
	local := map[string]bool{}
	for _, sv := range prof.DNS.Servers {
		if sv.Enabled && sv.Type == "local" {
			local[sv.Tag] = true
		}
	}
	if len(local) == 0 {
		return nil
	}
	var zones []string
	home := func(name string) bool { // dnsmasq answers it itself or asks a server of its own
		name = strings.ToLower(strings.Trim(strings.TrimSpace(name), "."))
		if inZone(name, "arpa") {
			return true // reverse lookups of the home: boguspriv, on unless switched off
		}
		for _, z := range zones {
			if inZone(name, z) {
				return true
			}
		}
		return false
	}
	find := func() (out []PlanFinding) {
		for i := range prof.DNS.Rules {
			r := &prof.DNS.Rules[i]
			if r.Disabled || !local[r.Server] {
				continue
			}
			var away []string
			for _, n := range r.Domain {
				if strings.Contains(strings.Trim(strings.TrimSpace(n), "."), ".") && !home(n) { // no dot: domainneeded
					away = append(away, strings.TrimSpace(n))
				}
			}
			for _, n := range r.DomainSuffix {
				if !home(n) {
					away = append(away, strings.TrimSpace(n))
				}
			}
			for _, id := range r.RuleSets {
				rl := prof.RoutingListByID(id)
				if rl == nil || !rl.Enabled {
					continue
				}
				outside := rl.Source != "" && generator.SingboxConsumableSource(rl)
				for _, n := range listNameEntries(*rl) {
					outside = outside || !home(n)
				}
				if outside {
					away = append(away, listName(rl))
				}
			}
			for _, g := range r.GeoSite {
				if strings.TrimSpace(g) != "private" { // the home's own names, reverse zones, router brands' pages
					away = append(away, g)
				}
			}
			if len(r.Domain)+len(r.DomainSuffix)+len(r.RuleSets)+len(r.GeoSite) == 0 {
				for _, q := range r.QueryType {
					if q != "PTR" { // addresses of the home are dnsmasq's to name
						away = append(away, q)
					}
				}
			}
			if len(away) > 0 {
				out = append(out, dnsFinding("dns.rule.local_loop", strings.Join(shortList(away, 3), ", "), platform.SeverityDegraded, platform.BlocksFeature))
			}
		}
		if def := prof.DNS.DefaultServer(false); def != nil && def.Type == "local" {
			out = append(out, dnsFinding("dns.rule.local_loop", dnsServerTag(*def), platform.SeverityDegraded, platform.BlocksFeature))
		}
		return out
	}
	// The router is read only when the profile alone leaves something to ask it about.
	if len(find()) == 0 || !s.routerAsksOnlyWayHop(port) {
		return nil
	}
	zones = s.lookups.homeZones(time.Now())
	return find()
}

// ---- an office's private answers, dropped by dnsmasq ----

// rebindFindings names the domains a DNS rule asks of an office's resolver while OpenWrt's dnsmasq, which
// passes the home's questions to WayHop, throws private addresses out of every answer it forwards.
// Only names typed into the rule: a list sent to a VPN provider's resolver has public answers.
func (s *Server) rebindFindings(cfg config.Config, prof *model.Profile) []PlanFinding {
	port := servedDNSPort(cfg, *prof)
	if port == 0 || s.detectedPlatform() != platform.OpenWrt {
		return nil
	}
	office := map[string]bool{}
	for _, sv := range prof.DNS.Servers {
		a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(sv.Server), "[]"))
		if sv.Enabled && (model.IsVPNDNSType(sv.Type) || err == nil && a.Unmap().IsPrivate()) {
			office[sv.Tag] = true
		}
	}
	var names []string
	for _, r := range prof.DNS.Rules {
		if !r.Disabled && office[r.Server] {
			names = append(append(names, r.DomainSuffix...), r.Domain...)
		}
	}
	if len(names) == 0 {
		return nil
	}
	dhcp, err := s.dnsRunner()("uci", "show", "dhcp")
	if err != nil {
		return nil
	}
	if _, ok := nativedns.ReadOpenWrtForward(dhcp, port); !ok {
		return nil
	}
	allowed, on := nativedns.RebindDomains(dhcp)
	if !on {
		return nil
	}
	allowed = append(allowed, s.lookups.homeZones(time.Now())...) // not passed to WayHop at all
	var out []PlanFinding
	seen := map[string]bool{}
next:
	for _, n := range names {
		n = strings.ToLower(strings.Trim(strings.TrimSpace(n), "."))
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		for _, z := range allowed {
			if inZone(n, z) {
				continue next
			}
		}
		out = append(out, dnsFinding("dns.rule.rebind", n, platform.SeverityDegraded, platform.BlocksNothing))
	}
	return out
}

// ---- a resolver behind the tunnel whose name it has to look up ----

// resolverLoopFindings reads the config the core would get, the operator's override included. WayHop's own
// resolver has no such loop (ownNamesUpstream).
func (s *Server) resolverLoopFindings(cfg config.Config, prof *model.Profile) []PlanFinding {
	if len(generator.TunnelNames(prof)) == 0 {
		return nil
	}
	detoured := false
	for _, sv := range prof.WithListDNS().DNS.Servers {
		detoured = detoured || sv.Enabled && sv.Detour != "" && sv.Detour != model.OutboundDirect
	}
	if !detoured && strings.TrimSpace(cfg.CoreOverride) == "" {
		return nil
	}
	opts, _ := s.genOptionsWithPlan(prof, cfg)
	res, err := generator.Generate(prof, opts)
	if err != nil {
		return nil // said by the checks that name the reason
	}
	resolver, through, loop := generator.ResolverLoop(res.Config)
	if !loop {
		return nil
	}
	if through != "" {
		resolver += " (" + endpointName(prof, through) + ")"
	}
	return []PlanFinding{dnsFinding("dns.resolver_loop", resolver, platform.SeverityDegraded, platform.BlocksFeature)}
}

// ---- the router's own resolver inside a kill-switched list ----

// upstreamHeldFindings names a resolver dnsmasq asks at an address a kill-switched list holds. The list
// takes the home's traffic to that address into its tunnel; the router's own question is not the
// home's traffic and leaves by the router's route, the provider's. OpenWrt only, where WayHop leaves
// dnsmasq's servers to the operator.
func (s *Server) upstreamHeldFindings(cfg config.Config, prof *model.Profile) []PlanFinding {
	if cfg.Demo || s.detectedPlatform() != platform.OpenWrt {
		return nil
	}
	var held []*model.RoutingList
	for i := range prof.RoutingLists {
		rl := &prof.RoutingLists[i]
		// A list for some devices only says nothing about the router.
		if rl.Enabled && model.ListKillSwitch(prof, *rl) && (rl.ScopeMode == "" || rl.ScopeMode == "all") && len(rl.Manual)+len(rl.CIDRCache) > 0 {
			held = append(held, rl)
		}
	}
	if len(held) == 0 {
		return nil
	}
	var out []PlanFinding
	run := s.dnsRunner()
	if port := routerDNSPort(s.detectedPlatform(), cfg, *prof); port > 0 {
		run = withRouterDNS(run, port)
	}
	for _, u := range nativedns.ForwarderUpstreams(run) {
		if strings.Contains(u, "@") {
			continue // bound to a link of the operator's choice
		}
		host, _, _ := strings.Cut(u, "#")
		a, err := netip.ParseAddr(host)
		if err != nil || a.IsLoopback() {
			continue
		}
		for _, rl := range held {
			if listHoldsAddr(rl, a.Unmap()) {
				f := dnsFinding("dns.upstream_in_kill_switch", a.String()+" ("+listName(rl)+")", platform.SeverityPrivacy, platform.BlocksNothing)
				f.Reason = platform.ReasonModeConflict
				out = append(out, f)
				break
			}
		}
	}
	return out
}

func listHoldsAddr(rl *model.RoutingList, a netip.Addr) bool {
	for _, src := range [][]string{rl.Manual, rl.CIDRCache} {
		for _, e := range src {
			e = strings.TrimSpace(e)
			if p, err := netip.ParsePrefix(e); err == nil && p.Contains(a) {
				return true
			}
			if b, err := netip.ParseAddr(e); err == nil && b.Unmap() == a {
				return true
			}
		}
	}
	return false
}
