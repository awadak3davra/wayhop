package server

import (
	"fmt"
	"net/netip"
	"strings"

	"wayhop/internal/config"
	"wayhop/internal/generator"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// corefreeform.go derives the core-free form of a configuration for the core guard (coreguard.go):
// the same configuration with everything only the sing-box core carries taken off it.
//
//   - Connections only the core carries are switched off; groups lose them, and a group left with
//     nothing the router carries goes too.
//   - A list or rule whose exit only the core carries: under a kill switch it is BLOCKED (fail-closed:
//     its traffic must never leave by the provider); otherwise it is switched off, so its traffic takes
//     the router's ordinary route. Candidates the core carries are dropped from a list that keeps
//     others. A default through the core goes direct, or is blocked under a kill switch.
//   - DNS servers only the core speaks (encrypted ones the router cannot carry itself, fakeip, servers
//     reached through the core) are switched off with the DNS rules that use them; the core's DNS
//     listener and FakeIP go. DNS then goes to the router's own resolver.
//   - What a kill switch kept in a tunnel stays out of the router's resolver (coreFreeRefusals): the
//     names of a list or rule the form blocks, and the queries a DNS server reached through a
//     kill-switched tunnel answered, are refused (NXDOMAIN) by the plane's dnsmasq file. A remote
//     rule-set's names are refused from the content WayHop decoded itself (internal/srs, kept on flash
//     by remotepersist.go) and its prefixes are dropped by the blocked list's zone. What cannot be
//     refused that way (geosite, a remote rule-set whose content is not loaded or holds matchers
//     dnsmasq cannot express) keeps the committed configuration.
//
// Whether the result really runs without the core is not decided here: the caller asks the same
// predicate an Apply does (datapathRequiresCore) and refuses otherwise.

// coreFreeProfile returns the core-free form of src and cfg and what it moved, in daemon English.
// src is never modified (store profiles are read-only): the form is a deep copy. singboxRequired is the
// platform's list of protocols with no native path; nativeResolver says WayHop's own forwarder speaks
// DoH/DoT (KeeneticOS), so those servers stay.
func coreFreeProfile(src model.Profile, cfg config.Config, singboxRequired []string, nativeResolver bool) (model.Profile, config.Config, []string, error) {
	p, err := cloneExecutionProfile(src)
	if err != nil {
		return model.Profile{}, cfg, nil, fmt.Errorf("copy the configuration: %w", err)
	}
	needs := make(map[string]bool, len(singboxRequired))
	for _, proto := range singboxRequired {
		needs[strings.ToLower(proto)] = true
	}
	var moved []string

	// Connections only the core carries. A tunnel carried over such connections alone (Carrier) with
	// no direct fallback cannot reach its server either, so it joins them until nothing changes.
	coreEP := map[string]bool{}
	for i := range p.Endpoints {
		if e := &p.Endpoints[i]; e.Enabled && endpointNeedsCore(e, needs) {
			coreEP[e.ID] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for i := range p.Endpoints {
			e := &p.Endpoints[i]
			if !e.Enabled || coreEP[e.ID] || e.Carrier == nil || e.Carrier.Direct || len(e.Carrier.Paths) == 0 {
				continue
			}
			all := true
			for _, path := range e.Carrier.Paths {
				all = all && coreEP[path]
			}
			if all {
				coreEP[e.ID], changed = true, true
			}
		}
	}

	// carriable: the router carries this exit without the core. reachesCore: the exit leads to a
	// connection only the core carries. coreOnly is both "not carriable" and "because of the core":
	// an exit that was already dead for another reason is left as the configuration has it.
	var carriable, reachesCore func(tag string, seen map[string]bool) bool
	carriable = func(tag string, seen map[string]bool) bool {
		if e := p.EndpointByID(tag); e != nil {
			return e.Enabled && !coreEP[tag]
		}
		if g := p.GroupByID(tag); g != nil {
			if seen[tag] {
				return false
			}
			seen[tag] = true
			members, _ := model.GroupMembersHeld(&p, g) // under a kill switch "direct" is no way out
			for _, m := range members {
				if carriable(m, seen) {
					return true
				}
			}
			return false
		}
		return true // direct, block, "", a list's own egress, an access policy
	}
	reachesCore = func(tag string, seen map[string]bool) bool {
		if coreEP[tag] {
			return true
		}
		if g := p.GroupByID(tag); g != nil && !seen[tag] {
			seen[tag] = true
			for _, m := range g.Members {
				if reachesCore(m, seen) {
					return true
				}
			}
		}
		return false
	}
	coreOnly := func(tag string) bool {
		return tag != "" && reachesCore(tag, map[string]bool{}) && !carriable(tag, map[string]bool{})
	}
	// Judged on the configuration as committed, before anything is removed below.
	removeGroup := map[string]bool{}
	for _, g := range p.Groups {
		if coreOnly(g.ID) {
			removeGroup[g.ID] = true
		}
	}
	// A kill switch covers a list when any candidate, or any group nested under its exit, has one
	// (model.ListKillSwitch), and a list may block by its own choice (model.ListFailsClosed): judged on the
	// committed configuration, and again on the form below.
	ksSrc := func(rl model.RoutingList) bool { return model.ListFailsClosed(&src, rl) }
	ksTag := func(prof *model.Profile, tag string) bool {
		return tag != "" && model.ListKillSwitch(prof, model.RoutingList{Outbound: tag})
	}
	ruleMsg := map[int]string{}
	listMsg := map[int]string{}

	// Rules.
	for i := range p.Rules {
		r := &p.Rules[i]
		if !coreOnly(r.Outbound) {
			continue
		}
		if r.Disabled {
			r.Outbound = model.OutboundDirect // off already; it must not name a connection that is off
			continue
		}
		ks := ksTag(&src, r.Outbound)
		switch {
		case r.Default && ks:
			r.Outbound = model.OutboundBlock
			ruleMsg[i] = "the default route is blocked (kill switch)"
		case r.Default:
			r.Outbound = model.OutboundDirect
			ruleMsg[i] = "the default route goes straight out through the WAN"
		case ks:
			r.Outbound = model.OutboundBlock
			ruleMsg[i] = "rule " + r.ID + " is blocked (kill switch)"
		default:
			r.Disabled, r.Outbound = true, model.OutboundDirect
			ruleMsg[i] = "rule " + r.ID + " takes the router's own route"
		}
	}

	// Routing lists.
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		if coreOnly(rl.DownloadVia) {
			rl.DownloadVia = "" // its feeds download directly; through the core they could not
		}
		if !rl.Enabled {
			// Off already; it must not name a connection that is off (Validate refuses that).
			if coreOnly(rl.Outbound) {
				rl.Outbound = model.OutboundDirect
			}
			var keep []string
			for _, c := range rl.Candidates {
				if !coreOnly(c) {
					keep = append(keep, c)
				}
			}
			rl.Candidates = keep
			continue
		}
		var keep []string
		for _, c := range rl.Candidates {
			if !coreOnly(c) {
				keep = append(keep, c)
			}
		}
		outCore := coreOnly(rl.Outbound)
		candCore := len(keep) != len(rl.Candidates)
		if !outCore && !candCore {
			continue
		}
		name := "list " + quoteName(listName(rl))
		if len(keep) > 0 {
			rl.Candidates = keep
			if outCore {
				rl.Outbound = keep[0]
			}
			listMsg[i] = name + " keeps only the exits the router carries itself"
			continue
		}
		if !outCore {
			// Every candidate went, but the list's own exit stays: it routes there alone.
			rl.Candidates, rl.Fastest = nil, nil
			listMsg[i] = name + " keeps only the exits the router carries itself"
			continue
		}
		if ksSrc(src.RoutingLists[i]) {
			rl.Outbound, rl.Candidates, rl.Fastest = model.OutboundBlock, nil, nil
			listMsg[i] = name + " is blocked (kill switch)"
			continue
		}
		rl.Enabled, rl.Outbound, rl.Candidates, rl.Fastest = false, model.OutboundDirect, nil, nil
		listMsg[i] = name + " takes the router's own route"
	}

	// DNS before the groups and connections change: coreOnly must still see what a detour names.
	dnsMoved := coreFreeDNS(&p, src, coreOnly, nativeResolver)

	// Groups: drop the members only the core carries, then the groups left with nothing.
	kept := p.Groups[:0]
	for _, g := range p.Groups {
		if removeGroup[g.ID] {
			continue
		}
		members := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			if coreEP[m] || removeGroup[m] {
				continue
			}
			members = append(members, m)
		}
		g.Members = members
		kept = append(kept, g)
	}
	p.Groups = kept

	// Fail-closed stays fail-closed. A list or rule under a kill switch whose kill switch the form lost
	// (the kill-switched candidate or nested group only the core carried went, and a kernel exit is
	// left) would leave by the provider the moment that exit drops: it is blocked instead.
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		if !rl.Enabled || rl.Outbound == model.OutboundBlock || !ksSrc(src.RoutingLists[i]) || model.ListFailsClosed(&p, *rl) {
			continue
		}
		rl.Outbound, rl.Candidates, rl.Fastest = model.OutboundBlock, nil, nil
		listMsg[i] = "list " + quoteName(listName(rl)) + " is blocked (kill switch)"
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Disabled || r.Outbound == model.OutboundBlock || !ksTag(&src, src.Rules[i].Outbound) || ksTag(&p, r.Outbound) {
			continue
		}
		r.Outbound = model.OutboundBlock
		if r.Default {
			ruleMsg[i] = "the default route is blocked (kill switch)"
		} else {
			ruleMsg[i] = "rule " + r.ID + " is blocked (kill switch)"
		}
	}
	for i := range p.Rules {
		if m, ok := ruleMsg[i]; ok {
			moved = append(moved, m)
		}
	}
	for i := range p.RoutingLists {
		if m, ok := listMsg[i]; ok {
			moved = append(moved, m)
		}
	}

	// Connections: switched off last, so the judgements above saw them as configured.
	var paused []string
	for i := range p.Endpoints {
		e := &p.Endpoints[i]
		if coreEP[e.ID] {
			e.Enabled = false
			paused = append(paused, quoteName(endpointLabel(*e)))
		}
		if e.Enabled && e.Carrier != nil {
			var paths []string
			for _, path := range e.Carrier.Paths {
				if !coreEP[path] {
					paths = append(paths, path)
				}
			}
			if len(paths) != len(e.Carrier.Paths) {
				carrier := *e.Carrier
				carrier.Paths = paths
				e.Carrier = &carrier
				if len(paths) == 0 {
					e.Carrier = nil // only Direct was left, which Carrier nil means
				}
			}
		}
	}
	if len(paused) > 0 {
		moved = append(moved, "connections only sing-box carries are paused ("+strings.Join(paused, ", ")+")")
	}

	moved = append(moved, dnsMoved...)

	// The bot sends through the core's local proxy when told to; the form is compiled without it. The
	// bot reads the live configuration, not this copy.
	if telegramNeedsCore(cfg) {
		cfg.Telegram.Via = ""
	}
	return p, cfg, moved, nil
}

// endpointNeedsCore: a sing-box connection whose protocol this platform has no native path for, or a
// userspace engine only the core can front.
func endpointNeedsCore(e *model.Endpoint, singboxRequired map[string]bool) bool {
	if !generator.EndpointNeedsSingbox(e) {
		return false
	}
	if e.Engine == model.EngineSingBox {
		return singboxRequired[strings.ToLower(string(e.Protocol))]
	}
	return true
}

// coreFreeDNS takes the core's DNS off p and says what it moved.
func coreFreeDNS(p *model.Profile, src model.Profile, coreOnly func(string) bool, nativeResolver bool) []string {
	d := p.DNS
	if d == nil || !d.Enabled {
		return nil
	}
	dns := *d
	dns.Servers = append([]model.DNSServer(nil), d.Servers...)
	dns.Rules = append([]model.DNSRule(nil), d.Rules...)
	p.DNS = &dns
	encrypted := map[string]bool{}
	for _, tag := range encryptedDNSTags(src, nativeResolver) {
		encrypted[tag] = true
	}
	tagOf := func(sv model.DNSServer) string {
		if sv.Tag != "" {
			return sv.Tag
		}
		return sv.Type
	}
	dropped := map[string]bool{}
	var names []string
	for changed := true; changed; {
		changed = false
		for i := range dns.Servers {
			sv := &dns.Servers[i]
			if !sv.Enabled {
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(sv.Type))
			if (model.IsEncryptedDNSType(sv.Type) && encrypted[tagOf(*sv)]) || typ == "fakeip" ||
				coreOnly(sv.Detour) || (sv.Endpoint != "" && coreOnly(sv.Endpoint)) ||
				(sv.DomainResolver != "" && dropped[sv.DomainResolver]) {
				sv.Enabled = false
				if sv.Tag != "" {
					dropped[sv.Tag] = true
				}
				names = append(names, quoteName(tagOf(*sv)))
				changed = true
			}
		}
	}
	for i := range dns.Servers {
		if sv := &dns.Servers[i]; !sv.Enabled && coreOnly(sv.Detour) {
			sv.Detour = "" // off; it must not name a connection that is off
		}
	}
	for i := range dns.Rules {
		if dropped[dns.Rules[i].Server] {
			dns.Rules[i].Disabled = true
		}
	}
	if dropped[dns.Final] {
		dns.Final = ""
	}
	dns.FakeIP = false
	served, by := dns.ServeClients, "the router's own resolver"
	if tag := nativeDefault(p, src, nativeResolver); tag != "" {
		// WayHop's own resolver goes on answering the home, encrypted: the clients do not fall back to
		// the provider's plain DNS because sing-box is gone. It sends no client subnet.
		dns.Final, dns.ClientSubnet, by = tag, "", "WayHop's own resolver"
	} else {
		dns.ServeClients = false
	}
	var out []string
	if len(names) > 0 {
		out = append(out, "DNS servers only sing-box speaks ("+strings.Join(names, ", ")+") are replaced by "+by)
	}
	if served && !dns.ServeClients {
		out = append(out, "sing-box's DNS listener for clients is replaced by the router's own resolver")
	}
	left := false
	for _, sv := range dns.Servers {
		left = left || sv.Enabled
	}
	if !left {
		dns.Enabled = false
	}
	return out
}

// nativeDefault is the server WayHop's own resolver asks by default in p, the core-free form of src
// with its core-only servers already off: src's own default when it is still there, otherwise the first
// encrypted one the resolver carries. "" when it cannot serve the clients: it does not run here, the
// plane served nobody, no such server is left, or the default was reached through a kill-switched
// connection (its queries are refused, coreFreeRefusals, and must not go another way).
func nativeDefault(p *model.Profile, src model.Profile, nativeResolver bool) string {
	d := p.DNS
	if !nativeResolver || !d.ServeClients {
		return ""
	}
	was := src.DNS.DefaultServer(false)
	if was != nil && was.Detour != "" && model.ListKillSwitch(&src, model.RoutingList{Outbound: was.Detour}) &&
		!serverOn(d, dnsServerTag(*was)) {
		return ""
	}
	carries := func(tag string) bool {
		try := *p
		plane := *d
		plane.Final = tag
		try.DNS = &plane
		ok, _ := keenetic.NativeResolverCarriesDefault(&try, keenetic.RoutePlanes{NativeResolver: true})
		return ok
	}
	if was != nil && was.Tag != "" && serverOn(d, was.Tag) && carries(was.Tag) {
		return was.Tag
	}
	for _, sv := range d.Servers {
		if sv.Enabled && sv.Tag != "" && model.IsEncryptedDNSType(sv.Type) && carries(sv.Tag) {
			return sv.Tag
		}
	}
	return ""
}

// serverOn reports whether the DNS plane has the server tag names, switched on.
func serverOn(d *model.DNSSettings, tag string) bool {
	for _, sv := range d.Servers {
		if sv.Enabled && dnsServerTag(sv) == tag {
			return true
		}
	}
	return false
}

// quoteName quotes a configured name for a daemon sentence.
func quoteName(s string) string { return `"` + s + `"` }

// coreFreeRefusal is what the core-free form's resolver refuses (pbr refuse.go: NXDOMAIN) so that it
// does not leak what a kill switch kept in the tunnel (review F2). Under the committed configuration
// those names were answered by sing-box (a kill-switched list's names are pinned to its DNS listener on
// KeeneticOS; a resolver reached through a kill-switched tunnel answered its DNS rules), and they
// failed with the tunnel. In the form they would be asked of the router's own resolver, by the
// provider's path and often in the clear: instead the plane's dnsmasq file refuses them.
type coreFreeRefusal struct {
	// Names are the refused names as configured (pbr normalizes them); All refuses every name nothing
	// more specific answers (the default DNS server was the kill-switched one).
	Names []string
	All   bool
	// RemoteLists are remote rule-set lists (by id) whose names are refused from the daemon's RAM copy
	// of their content (pbr Options.RefuseRemoteLists); the names stay out of the plan.
	RemoteLists []string
	// Moved are the daemon sentences for the guard's message; Subjects names what asked for a
	// refusal, for the error when the plane cannot refuse.
	Moved    []string
	Subjects []string
}

func (r coreFreeRefusal) empty() bool { return len(r.Names) == 0 && !r.All && len(r.RemoteLists) == 0 }

// remoteContentOf finds a remote rule-set list's content as WayHop decoded it, false when none of the
// list's current source is loaded.
type remoteContentOf func(rl model.RoutingList) (pbr.RemoteSet, bool)

// errNamesUnrefusable ends every refusal the resolver cannot give: the guard then keeps the committed
// configuration (fail closed) and says why.
const errNamesUnrefusable = "which the router's resolver cannot be told to refuse without sing-box, so the configuration is kept as it is (fail closed)"

// coreFreeRefusals is what form, the core-free form of src, has its resolver refuse, or an error
// naming what it could not refuse: a remote rule-set whose content is not loaded or holds keyword or
// regex matchers dnsmasq cannot express, geosite categories (only sing-box fetches those), a name
// dnsmasq does not take. remote finds a remote list's decoded content (nil: none is).
func coreFreeRefusals(src, form model.Profile, remote remoteContentOf) (coreFreeRefusal, error) {
	var out coreFreeRefusal
	// addRemote refuses the names of remote list rl from its decoded content.
	addRemote := func(subject string, rl model.RoutingList) error {
		var set pbr.RemoteSet
		ok := false
		if remote != nil {
			set, ok = remote(rl)
		}
		// Only the host: the address may carry a token, and this error stands in GET /api/state, the log
		// and the alert.
		source := redactSubscriptionSource(rl.Source)
		switch {
		case !ok:
			return fmt.Errorf("%s a remote rule-set (%s) whose content WayHop has not loaded (no copy on flash and no fetch yet), so its names cannot be refused without sing-box; the configuration is kept as it is (fail closed)",
				subject, source)
		case len(set.Unrepresentable) > 0:
			return fmt.Errorf("%s a remote rule-set (%s) that holds %s, matchers the router's resolver cannot refuse without sing-box; the configuration is kept as it is (fail closed)",
				subject, source, strings.Join(set.Unrepresentable, ", "))
		}
		if bad := pbr.UnrefusableNames(set.Domains); len(bad) > 0 {
			return fmt.Errorf("%s a remote rule-set (%s) that matches names (%s) %s",
				subject, source, strings.Join(shortList(bad, 3), ", "), errNamesUnrefusable)
		}
		out.RemoteLists = append(out.RemoteLists, rl.ID)
		return nil
	}
	add := func(subject string, names []string) error {
		if bad := pbr.UnrefusableNames(names); len(bad) > 0 {
			return fmt.Errorf("%s is under a kill switch and matches names (%s) %s",
				subject, strings.Join(shortList(bad, 3), ", "), errNamesUnrefusable)
		}
		out.Names = append(out.Names, names...)
		out.Subjects = append(out.Subjects, subject)
		return nil
	}
	// Lists the form blocks under a kill switch.
	for i, rl := range src.RoutingLists {
		f := form.RoutingLists[i]
		if !rl.Enabled || rl.Outbound == model.OutboundBlock || !f.Enabled || f.Outbound != model.OutboundBlock ||
			!model.ListFailsClosed(&src, rl) || !listHasNames(rl) {
			continue
		}
		subject := "list " + quoteName(listName(&rl))
		if rl.Source != "" {
			if err := addRemote(subject+" is under a kill switch and matches", rl); err != nil {
				return out, err
			}
		}
		names := listNameEntries(rl)
		if len(names) == 0 && rl.Source == "" {
			continue // a domain feed not fetched yet: no name is matched under either configuration
		}
		if len(names) > 0 {
			if err := add(subject, names); err != nil {
				return out, err
			}
		} else {
			out.Subjects = append(out.Subjects, subject)
		}
		if rl.Source != "" {
			out.Moved = append(out.Moved, "the names of "+subject+" (its remote rule-set included) are refused by the router's resolver and its addresses dropped (kill switch)")
			continue
		}
		out.Moved = append(out.Moved, "the names of "+subject+" are refused by the router's resolver (kill switch)")
	}
	// Rules the form blocks under a kill switch.
	for i, r := range src.Rules {
		f := form.Rules[i]
		if r.Disabled || r.Default || r.Outbound == model.OutboundBlock || f.Disabled || f.Outbound != model.OutboundBlock ||
			!model.ListKillSwitch(&src, model.RoutingList{Outbound: r.Outbound}) ||
			len(r.Domain)+len(r.DomainSuffix)+len(r.GeoSite) == 0 {
			continue
		}
		subject := "rule " + r.ID
		if len(r.GeoSite) > 0 {
			return out, fmt.Errorf("%s is under a kill switch and matches geosite categories (%s), whose content only sing-box downloads, %s",
				subject, strings.Join(shortList(r.GeoSite, 3), ", "), errNamesUnrefusable)
		}
		if err := add(subject, append(append([]string(nil), r.Domain...), r.DomainSuffix...)); err != nil {
			return out, err
		}
		out.Moved = append(out.Moved, "the names of "+subject+" are refused by the router's resolver (kill switch)")
	}
	// DNS servers reached through a kill-switched tunnel that the form drops. Only a plane that served
	// the LAN (serve_clients) answered anyone but the core, which is gone with them.
	d := src.DNS
	if d == nil || !d.Enabled || !d.ServeClients {
		return out, nil
	}
	defaults := map[string]bool{}
	for _, tun := range []bool{false, true} {
		if sv := d.DefaultServer(tun); sv != nil {
			defaults[dnsServerTag(*sv)] = true
		}
	}
	formOn := func(i int) bool {
		return form.DNS != nil && form.DNS.Enabled && i < len(form.DNS.Servers) && form.DNS.Servers[i].Enabled
	}
	for i, sv := range d.Servers {
		held := sv.Enabled && sv.Detour != "" && model.ListKillSwitch(&src, model.RoutingList{Outbound: sv.Detour})
		for _, own := range d.ListDNS() {
			// A list may block by its own choice when its tunnels are down.
			held = held || own.Tag == sv.Tag && model.ListFailsClosed(&src, *src.RoutingListByID(own.ListID))
		}
		if !held || formOn(i) {
			continue
		}
		tag := dnsServerTag(sv)
		subject := "DNS server " + quoteName(tag)
		if defaults[tag] {
			out.All = true
			out.Subjects = append(out.Subjects, subject)
			out.Moved = append(out.Moved, "every DNS query is refused by the router's resolver: the default "+subject+
				" was reached through a kill-switched tunnel")
			continue
		}
		asked := false
		for _, rule := range d.Rules {
			if rule.Disabled || rule.Server != sv.Tag {
				continue
			}
			if len(rule.GeoSite) > 0 {
				return out, fmt.Errorf("%s is reached through a kill-switched tunnel and DNS rule %s sends it geosite categories (%s), whose content only sing-box downloads, %s",
					subject, rule.ID, strings.Join(shortList(rule.GeoSite, 3), ", "), errNamesUnrefusable)
			}
			names := append(append([]string(nil), rule.Domain...), rule.DomainSuffix...)
			for _, id := range rule.RuleSets {
				rl := src.RoutingListByID(id)
				if rl == nil {
					return out, fmt.Errorf("%s is reached through a kill-switched tunnel and DNS rule %s sends it the names of rule-set %q, which is not a configured list, %s",
						subject, rule.ID, id, errNamesUnrefusable)
				}
				if rl.Source != "" {
					if err := addRemote(fmt.Sprintf("%s is reached through a kill-switched tunnel and DNS rule %s sends it", subject, rule.ID), *rl); err != nil {
						return out, err
					}
				}
				names = append(names, listNameEntries(*rl)...)
			}
			if len(rule.Domain)+len(rule.DomainSuffix)+len(rule.RuleSets) == 0 {
				out.All = true // it matches every name (a query type only)
			}
			if err := add(subject, names); err != nil {
				return out, err
			}
			asked = true
		}
		if asked {
			out.Moved = append(out.Moved, "the queries "+subject+" answered are refused by the router's resolver (it was reached through a kill-switched tunnel)")
		}
	}
	return out, nil
}

// dnsServerTag is a DNS server's tag as rules name it (its type when it has none).
func dnsServerTag(sv model.DNSServer) string {
	if sv.Tag != "" {
		return sv.Tag
	}
	return sv.Type
}

// listNameEntries are a list's entries that name something: its manual entries and fetched domain
// feed, without addresses, prefixes and comments.
func listNameEntries(rl model.RoutingList) []string {
	var out []string
	for _, src := range [][]string{rl.Manual, rl.DomainCache} {
		for _, e := range src {
			e = strings.TrimSpace(e)
			if e == "" || strings.HasPrefix(e, "#") || strings.HasPrefix(e, "!") {
				continue
			}
			if _, err := netip.ParsePrefix(e); err == nil {
				continue
			}
			if _, err := netip.ParseAddr(e); err == nil {
				continue
			}
			out = append(out, e)
		}
	}
	return out
}

// formRefusesNames reports whether the form's materialization makes the router's resolver refuse what
// r asks: the kernel plane is installed and carries the refusal, and the dnsmasq file it writes holds
// it (the KeeneticOS policy file, or the OpenWrt fast plane's snippet, which syncFastDNS writes for
// every fast plan and verifies by its canary). "" when it does, otherwise why not.
func formRefusesNames(m *executionMaterializationV1, r coreFreeRefusal) string {
	plan := m.kernelPlan()
	if plan != nil && len(r.RemoteLists) > 0 {
		// A remote list's names come from the RAM copy, which only the fast plane's snippet reads, and
		// only for a list the plan carries (its zone, whose sets take the list's prefixes too).
		if m.Kernel.Ipset != nil || !plan.FastDNS {
			return "the names of a remote rule-set are refused only by the OpenWrt fast plane's dnsmasq file"
		}
		carried := map[string]bool{}
		for _, id := range plan.RemoteLists() {
			carried[id] = true
		}
		refused := map[string]bool{}
		for _, id := range plan.RefusedRemoteLists {
			refused[id] = true
		}
		for _, id := range r.RemoteLists {
			if !carried[id] || !refused[id] {
				return "the routing plane does not carry the content of remote list " + quoteName(id)
			}
		}
	}
	switch {
	case plan == nil:
		return "the router runs no kernel routing plane for it"
	case !plan.RefusesNames():
		return "the router's routing plane does not carry them"
	case m.Kernel.Ipset != nil:
		if !strings.Contains(string(m.Kernel.Ipset.DnsmasqConf), pbr.RefuseHeader) {
			return "the router's policy file for dnsmasq does not carry them"
		}
		return ""
	case !plan.FastDNS:
		return "the router's routing mode gives dnsmasq no file of WayHop's"
	}
	return ""
}

// listHasNames reports a list that matches by name: domain entries, a domain feed, or a remote
// rule-set whose content may hold names.
func listHasNames(rl model.RoutingList) bool {
	return rl.Source != "" || rl.DomainSource != "" || len(rl.DomainCache) > 0 || len(listNameEntries(rl)) > 0
}

// killSwitchBlocks names the lists and rules form blocks because a kill switch covered them on src,
// keyed as pbr Options.KillSwitchBlocks takes them: their kernel zones are held by the KeeneticOS kill
// switch backstop through NDM's netfilter rebuilds, as the kill-switched tunnel zones they stand in
// for are. Nil when there is none.
func killSwitchBlocks(src, form model.Profile) map[string]bool {
	var out map[string]bool
	mark := func(key string) {
		if out == nil {
			out = map[string]bool{}
		}
		out[key] = true
	}
	for i, rl := range src.RoutingLists {
		f := form.RoutingLists[i]
		if rl.Enabled && rl.Outbound != model.OutboundBlock && f.Enabled && f.Outbound == model.OutboundBlock && model.ListFailsClosed(&src, rl) {
			mark(pbr.ZoneFromList + ":" + rl.ID)
		}
	}
	for i, r := range src.Rules {
		f := form.Rules[i]
		if !r.Disabled && r.Outbound != model.OutboundBlock && !f.Disabled && f.Outbound == model.OutboundBlock &&
			model.ListKillSwitch(&src, model.RoutingList{Outbound: r.Outbound}) {
			mark(pbr.ZoneFromRule + ":" + r.ID)
		}
	}
	return out
}
