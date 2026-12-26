package generator

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"strings"

	"wayhop/internal/model"
)

// A DNS rule matches a question, and a question has no address yet. sing-box still accepts a rule-set with
// ip_cidr in one: the rule then takes EVERY name, asks its server, and only afterwards compares the
// answer with the prefixes ("address filter", deprecated in 1.14 and gone in 1.16). With a routing list
// that holds one address, "block this list" refused every question of the house, and "ask this list's
// names at X" showed X every name, those behind a kill switch too. So a DNS rule names the list's
// names alone: the list's own set where it holds nothing else, a second set with only the names where it does.

// dnsNamesTag is the inline set with the names of a list whose "rsm-" set also holds prefixes.
func dnsNamesTag(id string) string { return "rsd-" + id }

// dnsNamesFileID is the list id the names of a downloaded feed go under when its "rsf-" file also holds
// prefixes. The rest of the daemon knows rule-set files by "rsf-".
func dnsNamesFileID(id string) string { return id + "~names" }

// dnsUsedSets are the tags of the sets the rules of block refer to.
func dnsUsedSets(block map[string]any) map[string]bool {
	used := map[string]bool{}
	var walk func(rules any)
	walk = func(rules any) {
		list, _ := rules.([]map[string]any)
		for _, r := range list {
			tags, _ := r["rule_set"].([]string)
			for _, t := range tags {
				used[t] = true
			}
			walk(r["rules"])
		}
	}
	walk(block["rules"])
	return used
}

// dnsNameSets are the names-only sets the rules of block refer to, with their files.
func dnsNameSets(p *model.Profile, block map[string]any, hybrid bool, ruleSetDir string) (sets []map[string]any, files []RuleSetFile) {
	used := dnsUsedSets(block)
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		inline, file := dnsNamesTag(rl.ID), ruleSetFileTag(dnsNamesFileID(rl.ID))
		if !used[inline] && !used[file] {
			continue
		}
		dom, _, feedDom, _ := listCoreEntries(p, rl, hybrid, ruleSetDir != "")
		if used[inline] {
			sets = append(sets, map[string]any{"tag": inline, "type": "inline", "rules": []map[string]any{{"domain_suffix": dom}}})
		}
		if used[file] {
			f := ruleSetFileFor(dnsNamesFileID(rl.ID), ruleSetDir, feedDom, nil)
			sets = append(sets, map[string]any{"tag": f.Tag, "type": "local", "format": "source", "path": f.Path})
			files = append(files, f)
		}
	}
	return sets, files
}

// listDNSNoName is a name nobody asks for (RFC 2606): see dnsFrom.
const listDNSNoName = "list-dns.invalid"

// listDNSRule is the derived lookup rule id belongs to, nil for a rule of the user's.
func listDNSRule(d *model.DNSSettings, id string) *model.ListDNS {
	for _, l := range d.ListDNS() {
		if l.Tag == id {
			return &l
		}
	}
	return nil
}

// NamesNeeded are the lists whose own lookups (RoutingList.OwnDNS) the core named by coreVersion may need the
// names of. sing-box 1.12 goes through a downloaded set rule by rule and stops at the first that fits; a rule of
// addresses alone fits every question there, so no form of the DNS rule sees the names behind it, and they
// were asked at the default resolver. Given the names (Options.ListNames), the rule names a set of those.
func NamesNeeded(p *model.Profile, coreVersion string) (out []*model.RoutingList) {
	if m := coreMinor(coreVersion); m < 0 || m > 12 {
		return nil
	}
	for i := range p.RoutingLists {
		if rl := &p.RoutingLists[i]; rl.Enabled && rl.OwnDNS && rl.Source != "" && model.ListDNSApplies(rl) && singboxConsumableSource(rl) {
			out = append(out, rl)
		}
	}
	return out
}

// HeldNamesTag is the inline set with the names of rl's source: of that source alone, so the names of an
// earlier one are not taken for them (server/listnames.go reads them back from the config).
func HeldNamesTag(rl *model.RoutingList) string {
	sum := sha256.Sum256([]byte(rl.Source))
	return dnsNamesTag(rl.ID) + "~" + hex.EncodeToString(sum[:4])
}

// heldNames is tags with the downloaded set of the list given way to its names, where they are given.
func (o Options) heldNames(p *model.Profile, listID string, tags []string) []string {
	rl := p.RoutingListByID(listID)
	if rl == nil || len(o.ListNames[listID]) == 0 || !slices.Contains(NamesNeeded(p, o.CoreVersion), rl) {
		return tags
	}
	out := slices.Clone(tags)
	for i, t := range out {
		if t == "rs-"+listID {
			out[i] = HeldNamesTag(rl)
		}
	}
	return out
}

func heldNameSets(p *model.Profile, block map[string]any, opts Options) (sets []map[string]any) {
	used := dnsUsedSets(block)
	for _, rl := range NamesNeeded(p, opts.CoreVersion) {
		if tag := HeldNamesTag(rl); used[tag] {
			sets = append(sets, map[string]any{"tag": tag, "type": "inline", "rules": []map[string]any{{"domain_suffix": opts.ListNames[rl.ID]}}})
		}
	}
	return sets
}

// kernelListSets are the downloaded sets the rules of block name for lists the fast plane keeps out of the core.
func kernelListSets(p *model.Profile, block map[string]any, opts Options) (sets []map[string]any) {
	if !opts.Hybrid || !opts.FastDNS {
		return nil
	}
	used := dnsUsedSets(block)
	for i := range p.RoutingLists {
		if rl := &p.RoutingLists[i]; used["rs-"+rl.ID] && kernelRoutedList(p, rl, true) {
			sets = append(sets, remoteRuleSet(rl, opts.RuleSetDetour))
		}
	}
	return sets
}

// dnsRuleNames reports a DNS rule in use that names the list, one of the user's or the list's own.
func dnsRuleNames(p *model.Profile, listID string) bool {
	return p.DNS != nil && p.DNS.Enabled && slices.ContainsFunc(p.DNS.Rules, func(r model.DNSRule) bool {
		return !r.Disabled && slices.Contains(r.RuleSets, listID)
	})
}

// listDNSExits sends the lookups of each list in kernel (Options.KernelLists) through a selector of the
// list's own exits instead of its outbound: a group in the core elects for itself, and a list's fastest
// tunnel is known to the kernel alone. The daemon moves the selector (server/listdns.go). A list with one way
// out needs none.
func listDNSExits(p *model.Profile, kernel map[string]bool) *model.Profile {
	var q *model.Profile
	for _, l := range p.DNS.ListDNS() {
		rl := p.RoutingListByID(l.ListID)
		if !kernel[l.ListID] || rl == nil {
			continue
		}
		exits := model.ListExits(p, *rl)
		if len(exits) < 2 {
			continue
		}
		if q == nil {
			c, d := *p, *p.DNS
			d.Servers = slices.Clone(d.Servers)
			c.DNS, c.Groups = &d, slices.Clone(p.Groups)
			q = &c
		}
		q.Groups = append(q.Groups, model.Group{ID: l.Tag, Type: model.GroupSelector, Members: exits})
		for i := range q.DNS.Servers {
			if q.DNS.Servers[i].Tag == l.Tag {
				q.DNS.Servers[i].Detour = l.Tag
			}
		}
	}
	if q == nil {
		return p
	}
	return q
}

// fakeIPDefault makes a FakeIP server that would be the default resolver one the core starts with:
// sing-box refuses it as the default ("default server cannot be fakeip"). Address questions no rule takes
// go to it by a last rule, everything else to the resolver that answers without a TUN.
func fakeIPDefault(block map[string]any, servers []map[string]any) {
	def, _ := block["final"].(string)
	var fake, real string
	for i, s := range servers {
		tag, _ := s["tag"].(string)
		typ, _ := s["type"].(string)
		if typ == "fakeip" && (tag == def || def == "" && i == 0) {
			fake = tag
		}
		if real == "" && typ != "fakeip" && !model.IsVPNDNSType(typ) {
			real = tag
		}
	}
	if fake == "" || real == "" {
		return
	}
	block["final"] = real
	rules, _ := block["rules"].([]map[string]any)
	block["rules"] = append(rules, map[string]any{"query_type": []string{"A", "AAAA"}, "server": fake})
}

// DNSRemoteLists are the lists an enabled DNS rule names whose rule-set the core downloads itself (tag
// "rs-"): what they hold is not known here, and a rule of addresses alone in one makes the DNS rule take
// every name. Left out are the rules it does not widen (measured on 1.13.13 and 1.14.3): one with names
// or a geosite category of its own, one asking a FakeIP server, and from 1.14 one with a query type.
func DNSRemoteLists(p *model.Profile, opts Options) []*model.RoutingList {
	if p.DNS == nil || !p.DNS.Enabled {
		return nil
	}
	asked := map[string]bool{"reject": true}
	for _, s := range p.DNS.Servers {
		if s.Enabled && s.Type != "fakeip" {
			asked[s.Tag] = true
		}
	}
	var out []*model.RoutingList
	seen := map[string]bool{}
	for i := range p.DNS.Rules {
		r := &p.DNS.Rules[i]
		if listDNSRule(p.DNS, r.ID) != nil {
			continue // a list's own lookups do not read its addresses (dnsFrom)
		}
		if r.Disabled || len(r.GeoSite)+len(r.Domain)+len(r.DomainSuffix) > 0 || !asked[r.Server] ||
			len(r.QueryType) > 0 && VPNDNSCarried(opts.CoreVersion) {
			continue
		}
		for _, id := range r.RuleSets {
			if !seen[id] && slices.Contains(dnsListTagsFor(p, id, opts.Hybrid, opts.FastDNS, ""), "rs-"+id) {
				seen[id] = true
				out = append(out, p.RoutingListByID(id))
			}
		}
	}
	return out
}

// TunnelNames are the host names the profile's connections are dialled by.
func TunnelNames(p *model.Profile) []string {
	var out []string
	seen := map[string]bool{}
	for i := range p.Endpoints {
		e := &p.Endpoints[i]
		if !e.Enabled {
			continue
		}
		for _, h := range e.ServerAddresses() {
			h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
			if h == "" || seen[h] || net.ParseIP(strings.Trim(h, "[]")) != nil || !model.PlausibleName(h, false) {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// namesResolver is how the names of the profile's own connections are looked up (tunnelNamesResolver).
type namesResolver struct {
	def    string         // the resolver named without this file: dnsDefaultResolverTag
	tag    string         // for route.default_domain_resolver
	direct string         // the encrypted server asked without a tunnel, "" when none is needed
	rule   map[string]any // the rule that sends the names there, nil when none is needed
}

// asksDirectly reports a server of the block that is asked without a tunnel and without a name to look up in
// one: it has an address, or a resolver of its own that has.
func asksDirectly(s map[string]any, byTag map[string]map[string]any) bool {
	for range 2 {
		typ, _ := s["type"].(string)
		if s == nil || s["detour"] != nil || typ == "local" || typ == "fakeip" || model.IsVPNDNSType(typ) {
			return false
		}
		addr, _ := s["server"].(string)
		if net.ParseIP(strings.Trim(strings.TrimSpace(addr), "[]")) != nil {
			return true
		}
		s = byTag[domainResolverTag(s["domain_resolver"])]
	}
	return false
}

// answeredDirectly reports a name whose address questions the profile's own rules, or its default, already send
// to such a server. It stays there: the rule may be the operator's own way out of the loop below, and the
// provider may block the server a rule of WayHop's would ask instead.
func answeredDirectly(p *model.Profile, servers []map[string]any, byTag map[string]map[string]any, name string) bool {
	for _, q := range [][2]string{{"A", "1"}, {"AAAA", "28"}} {
		taken, direct := false, false
		for i := range p.DNS.Rules {
			r := &p.DNS.Rules[i]
			if r.Disabled || r.Server != "reject" && byTag[r.Server] == nil {
				continue
			}
			to := asksDirectly(byTag[r.Server], byTag)
			if taken = dnsRuleTakes(p, r, name, q[0], q[1]); taken {
				direct = to
				break
			}
			// A list the core downloads, or a category, may hold the name.
			unread := len(r.GeoSite) > 0
			for _, id := range r.RuleSets {
				unread = unread || slices.Contains(dnsListTags(p, id, false), "rs-"+id)
			}
			if unread && !to {
				return false
			}
		}
		if !taken {
			def := byTag[p.DNS.Final]
			if def == nil && len(servers) > 0 {
				def = servers[0]
			}
			direct = asksDirectly(def, byTag)
		}
		if !direct {
			return false
		}
	}
	return true
}

// tunnelNamesResolver gives the names of the profile's own connections a resolver that needs none of them.
//
// When the core answers the home network, the router's resolver forwards to the core, and the core's
// encrypted server is usually reached through a tunnel. The core asked "local" for the tunnel's server,
// that is dnsmasq, dnsmasq asked the core, and the core asked through the tunnel: after a restart there
// was neither tunnel nor DNS, for the whole house. The question that comes back is therefore answered over
// a direct encrypted connection, whatever default_domain_resolver says (an operator may set it by hand)
// and for the router's other programs too. Where dnsmasq asks elsewhere the rule is never reached. Without
// a "local" or direct server the detoured one was named outright, with the same end.
func tunnelNamesResolver(p *model.Profile, block map[string]any, serveClients bool) namesResolver {
	r := namesResolver{def: dnsDefaultResolverTag(block)}
	r.tag = r.def
	names := TunnelNames(p)
	servers, _ := block["servers"].([]map[string]any)
	byTag := map[string]map[string]any{}
	detoured, defDetoured := false, false
	for _, s := range servers {
		tag, _ := s["tag"].(string)
		byTag[tag] = s
		_, d := s["detour"]
		detoured = detoured || d
		defDetoured = defDetoured || d && tag == r.def
	}
	if !defDetoured {
		names = slices.DeleteFunc(names, func(n string) bool { return answeredDirectly(p, servers, byTag, n) })
	}
	if len(names) == 0 || !defDetoured && !(detoured && serveClients) {
		return r
	}
	encrypted := func(s map[string]any) bool { t, _ := s["type"].(string); return model.IsEncryptedDNSType(t) }
	for _, s := range servers {
		if encrypted(s) && r.direct == "" && asksDirectly(s, byTag) {
			r.direct, _ = s["tag"].(string)
		}
	}
	if r.direct == "" {
		for _, s := range servers {
			addr, _ := s["server"].(string)
			if !encrypted(s) || net.ParseIP(strings.Trim(strings.TrimSpace(addr), "[]")) == nil {
				continue
			}
			r.direct = "wayhop-direct"
			for byTag[r.direct] != nil {
				r.direct += "-"
			}
			c := map[string]any{}
			for k, v := range s {
				if k != "detour" && k != "tag" {
					c[k] = v
				}
			}
			c["tag"] = r.direct
			block["servers"] = append(servers, c)
			break
		}
	}
	if r.direct == "" {
		return r
	}
	if defDetoured {
		r.tag = r.direct
	}
	if serveClients {
		// Addresses only: an ECH lookup of the same name goes where the profile's rules send it
		// (ECHLookupFor). disable_cache: 1.12 and 1.13 hold a lock per question while it is asked, and
		// the question that comes back would wait for the one that sent it.
		r.rule = map[string]any{"domain": names, "query_type": []string{"A", "AAAA"}, "server": r.direct, "disable_cache": true}
		rules, _ := block["rules"].([]map[string]any)
		block["rules"] = append([]map[string]any{r.rule}, rules...)
	}
	return r
}

// settle takes back what tunnelNamesResolver added when the operator's core override replaced the DNS
// servers: a rule or a default naming a server that is not there would stop the core.
func (r namesResolver) settle(cfg map[string]any) {
	dns, ok := cfg["dns"].(map[string]any)
	if r.direct == "" || !ok || listHasTag(dns["servers"], r.direct) {
		return
	}
	if r.rule != nil {
		kept, dropped := []any{}, false
		forEachObject(dns["rules"], func(m map[string]any) {
			if m["server"] == r.direct && fmt.Sprint(m["domain"]) == fmt.Sprint(r.rule["domain"]) {
				dropped = true
				return
			}
			kept = append(kept, m)
		})
		if dropped {
			dns["rules"] = kept
		}
	}
	if route, ok := cfg["route"].(map[string]any); ok && r.tag != r.def {
		if d, ok := route["default_domain_resolver"].(map[string]any); ok && d["server"] == r.tag {
			d["server"] = r.def
		}
	}
}
