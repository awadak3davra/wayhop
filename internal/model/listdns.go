package model

import (
	"net/netip"
	"strings"
)

// listdns.go derives the DNS side of RoutingList.OwnDNS: the names of a ticked list are asked through the
// exit its traffic takes. The profile stores the tick alone. The resolver and the rule are made here, each
// time, from the resolvers the user chose, and are never written to the store, a backup or the DNS page's
// form: what builds or judges the running plane reads WithListDNS, what edits the settings reads p.DNS.

// ListDNSPrefix starts the name of everything derived: the server's tag, the rule's id and, where the kernel
// routes the list, the exit's tag (generator.Options.KernelLists).
const ListDNSPrefix = "list-dns:"

// ListDNS is one list's derived lookup.
type ListDNS struct {
	ListID string
	Tag    string
	From   string // the tag of the user's resolver that is asked
}

// Why a list cannot look its names up through its own exit (Profile.ListDNSProblem).
const (
	ListDNSScoped     = "scoped"      // the list is for some devices only
	ListDNSNoNames    = "no_names"    // it holds addresses alone
	ListDNSTextSource = "text_source" // its names are in a file the core cannot read
	ListDNSOff        = "dns_off"     // WayHop does not manage DNS
	ListDNSNotServing = "not_serving" // devices' questions do not come to WayHop
	ListDNSNoResolver = "no_resolver" // no resolver of the user's can be asked through the exit
)

// CoreReadsSource reports whether the proxy core can load the list's Source: a compiled .srs or a rule-set
// .json, by the URL's extension or as the user stated in Format.
func (rl *RoutingList) CoreReadsSource() bool {
	if rl.Format == "binary" || rl.Format == "source" {
		return true // explicit user intent: trust it
	}
	kind := RuleSetURLKind(rl.Source)
	return kind == "binary" || kind == "source"
}

// ListDNSApplies reports a list whose names could be asked through its exit at all: "direct" and "block"
// have no exit of their own, and the tick means nothing there.
func ListDNSApplies(rl *RoutingList) bool { return rl.Outbound != "" && !isBuiltin(rl.Outbound) }

// ListDNSProblem says why the names of rl cannot be asked through its exit, "" when they can.
//
// A device scope is refused, not applied to everybody: the home's resolver asks for all devices, so the
// question that reaches the core does not say whose it is.
func (p *Profile) ListDNSProblem(rl *RoutingList) string {
	if rl.ScopeMode == "only" || rl.ScopeMode == "except" {
		return ListDNSScoped
	}
	if !(rl.Source != "" && rl.CoreReadsSource()) && rl.DomainSource == "" && !holdsNames(rl.Manual) {
		if rl.Source != "" {
			return ListDNSTextSource
		}
		return ListDNSNoNames
	}
	if p.DNS == nil || !p.DNS.Enabled {
		return ListDNSOff
	}
	if !p.DNS.ServeClients {
		return ListDNSNotServing
	}
	if p.listResolver(rl) == nil {
		return ListDNSNoResolver
	}
	return ""
}

func holdsNames(entries []string) bool {
	for _, e := range entries {
		if e = strings.TrimSpace(e); e == "" || strings.HasPrefix(e, "#") || strings.HasPrefix(e, "!") {
			continue
		}
		if _, err := netip.ParsePrefix(e); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(strings.Trim(e, "[]")); err != nil {
			return true
		}
	}
	return false
}

// listResolver is the user's resolver asked through the list's exit: the default one, or the first enabled
// encrypted one when the default cannot be sent there. nil when there is none; none is ever invented.
func (p *Profile) listResolver(rl *RoutingList) *DNSServer {
	tcpOnly := false // an SSH server forwards TCP alone
	for _, id := range ListCandidates(p, *rl) {
		e := p.EndpointByID(id)
		tcpOnly = tcpOnly || e != nil && e.Protocol == ProtoSSH
	}
	fits := func(s *DNSServer) bool {
		if !s.Enabled || !networkDNSTypes[s.Type] || tcpOnly && s.Type != "https" && s.Type != "tls" && s.Type != "tcp" {
			return false
		}
		// An address of the home or of the provider's own network is not behind the exit, unless the user
		// already asks it there.
		a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(s.Server), "[]"))
		a = a.Unmap()
		return err != nil || s.Detour == rl.Outbound || a.IsGlobalUnicast() && !a.IsPrivate() && !sharedAddrs.Contains(a)
	}
	if def := p.DNS.DefaultServer(true); def != nil && fits(def) {
		return def
	}
	for i := range p.DNS.Servers {
		if s := &p.DNS.Servers[i]; isEncryptedDNSType(s.Type) && fits(s) {
			return s
		}
	}
	return nil
}

var sharedAddrs = netip.MustParsePrefix("100.64.0.0/10") // the provider's side of a carrier NAT

// WithListDNS is the profile with the DNS settings the router runs: the user's own plus, for each enabled list
// with OwnDNS that can have it, one server and one rule. The user's rules come first, then these in the
// order of the lists, as traffic is matched. Without such a list it is p itself. The copy shares everything
// but DNS with p, and asking again returns it unchanged.
func (p *Profile) WithListDNS() *Profile {
	if p == nil || p.DNS == nil || !p.DNS.Enabled || p.DNS.lists != nil {
		return p
	}
	var d *DNSSettings
	var taken map[string]bool
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		if !rl.Enabled || !rl.OwnDNS || !ListDNSApplies(rl) || !p.exitStands(rl.Outbound) || p.ListDNSProblem(rl) != "" {
			continue
		}
		if d == nil {
			c := *p.DNS
			c.Servers = append([]DNSServer(nil), p.DNS.Servers...)
			c.Rules = append([]DNSRule(nil), p.DNS.Rules...)
			d, taken = &c, p.dnsNames()
		}
		tag := ListDNSPrefix + rl.ID
		for taken[tag] {
			tag += "-"
		}
		taken[tag] = true
		sv := *p.listResolver(rl)
		d.lists = append(d.lists, ListDNS{ListID: rl.ID, Tag: tag, From: sv.Tag})
		sv.Tag, sv.Detour = tag, rl.Outbound
		d.Servers = append(d.Servers, sv)
		d.Rules = append(d.Rules, DNSRule{ID: tag, RuleSets: []string{rl.ID}, Server: tag})
	}
	if d == nil {
		return p
	}
	q := *p
	q.DNS = d
	return &q
}

// exitStands reports an exit a server may be sent through: a switched-off or missing one is Validate's to
// name, on the list itself.
func (p *Profile) exitStands(id string) bool {
	if e := p.EndpointByID(id); e != nil {
		return e.Enabled
	}
	_, policy := NDMPolicyName(id)
	return policy || p.GroupByID(id) != nil
}

// dnsNames is every name a derived one must not repeat: the DNS plane's own and the exits'.
func (p *Profile) dnsNames() map[string]bool {
	out := map[string]bool{}
	for i := range p.DNS.Servers {
		out[p.DNS.Servers[i].Tag] = true
	}
	for i := range p.DNS.Rules {
		out[p.DNS.Rules[i].ID] = true
	}
	for i := range p.Endpoints {
		out[p.Endpoints[i].ID] = true
	}
	for i := range p.Groups {
		out[p.Groups[i].ID] = true
	}
	return out
}

// ListDNS are the derived lookups of settings WithListDNS returned, in the order of the lists.
func (d *DNSSettings) ListDNS() []ListDNS {
	if d == nil {
		return nil
	}
	return d.lists
}

// ListDNSOf is the derived lookup of one list, nil when it has none.
func (d *DNSSettings) ListDNSOf(listID string) *ListDNS {
	for i, l := range d.ListDNS() {
		if l.ListID == listID {
			return &d.lists[i]
		}
	}
	return nil
}

// ListExits are the ways out the kernel may have the list's traffic on: its tunnels and, unless it must not
// leave by the provider, "direct", where the kernel sends it when no tunnel's link is left.
func ListExits(p *Profile, rl RoutingList) []string {
	closed := ListFailsClosed(p, rl)
	if !FastestActive(p, rl) {
		rl.Candidates = nil // no choice: it goes by its first tunnel or its group
	}
	var out []string
	for _, id := range ListCandidates(p, rl) {
		if e := p.EndpointByID(id); e != nil && e.Enabled {
			out = append(out, id)
		}
	}
	if len(out) > 0 && !closed {
		out = append(out, OutboundDirect)
	}
	return out
}
