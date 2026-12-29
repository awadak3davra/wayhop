package server

import (
	"net/netip"
	"slices"
	"strings"

	"wayhop/internal/changeset"
	"wayhop/internal/model"
	"wayhop/internal/tgbot"
)

// tgprotect.go answers one question for the chat: does a change let something out to the provider that a
// kill switch or encrypted DNS keeps from it now? The change is made on a copy of the profile and the two
// are compared, so that a list which starts to stand before another counts as well as one that is moved.

// weakens says whether c takes protection away. base is what is applied, for an undo; nil when unknown.
func (b tgBackend) weakens(p *model.Profile, c tgbot.Change) bool {
	if c.Op != tgbot.OpUndo && c.Op != tgbot.OpUndoAll {
		after, ok := foresee(p, c)
		return ok && unprotects(p, &after)
	}
	req, ok := undoRequest(c)
	base := b.s.appliedBaseline()
	if !ok || base == nil || base.Desired == nil {
		return false // nothing will be undone
	}
	cfg := b.s.config()
	after, settings, err := changeset.Undo(base.Desired.Profile, *p, base.Desired.Config, cfg, req)
	if err != nil {
		return false
	}
	if desiredRoutingMode(settings) != desiredRoutingMode(cfg) && holdsAnything(p) {
		return true // the mode decides whose traffic the kill switch sees
	}
	return unprotects(p, &after)
}

// holdsAnything says whether p holds any traffic back at all.
func holdsAnything(p *model.Profile) bool {
	return held(p, defaultOutbound(p)) ||
		slices.ContainsFunc(p.Rules, func(r model.Rule) bool { return !r.Disabled && held(p, r.Outbound) }) ||
		slices.ContainsFunc(p.RoutingLists, func(l model.RoutingList) bool { return l.Enabled && listHeld(p, &l) })
}

// foresee is the profile after c, as far as protection is concerned. ok is false for a change that has
// nothing to do with it, or that will be refused anyway.
func foresee(p *model.Profile, c tgbot.Change) (after model.Profile, ok bool) {
	after = *p
	after.RoutingLists, after.Groups, after.Rules = slices.Clone(p.RoutingLists), slices.Clone(p.Groups), slices.Clone(p.Rules)
	list := slices.IndexFunc(after.RoutingLists, func(l model.RoutingList) bool { return l.ID == c.ID })
	group := slices.IndexFunc(after.Groups, func(g model.Group) bool { return g.ID == c.ID })
	switch c.Op {
	case tgbot.OpGroupKill, tgbot.OpGroupDrop, tgbot.OpGroupDel:
		if group < 0 {
			return after, false
		}
		g := &after.Groups[group]
		switch c.Op {
		case tgbot.OpGroupKill:
			g.KillSwitch = c.Value == "on"
		case tgbot.OpGroupDrop: // it may be a group with a kill switch of its own
			g.Members = slices.DeleteFunc(slices.Clone(g.Members), func(m string) bool { return m == c.Value })
		case tgbot.OpGroupDel:
			after.Groups = slices.Delete(after.Groups, group, group+1)
		}
	case tgbot.OpListVia, tgbot.OpListOff, tgbot.OpListOn, tgbot.OpListAdd, tgbot.OpListDrop, tgbot.OpListDelete:
		if list < 0 {
			return after, false
		}
		l := &after.RoutingLists[list]
		switch c.Op {
		case tgbot.OpListVia:
			l.Outbound, l.Candidates, l.Fastest = c.Value, nil, nil
		case tgbot.OpListOff, tgbot.OpListOn:
			l.Enabled = c.Op == tgbot.OpListOn
		case tgbot.OpListAdd:
			l.Manual = append(slices.Clone(l.Manual), c.Values...)
		case tgbot.OpListDrop:
			l.Manual = slices.DeleteFunc(slices.Clone(l.Manual), func(s string) bool { return s == c.Value })
		case tgbot.OpListDelete:
			after.RoutingLists = slices.Delete(after.RoutingLists, list, list+1)
		}
	case tgbot.OpListNew, tgbot.OpListPreset: // both are saved after every other list
		l := model.RoutingList{ID: "\x00new", Enabled: true, Outbound: c.Value, Manual: c.Values}
		if c.Op == tgbot.OpListPreset {
			l.Source = "preset"
		}
		after.RoutingLists = append(after.RoutingLists, l)
	case tgbot.OpDefault:
		after.Rules = slices.DeleteFunc(after.Rules, func(r model.Rule) bool { return r.Default })
		after.Rules = append(after.Rules, model.Rule{ID: "\x00rest", Default: true, Outbound: c.Value})
	case tgbot.OpSite:
		if _, err := routeSite(&after, siteKey(c.ID), c.Value, c.ID); err != nil {
			return after, false
		}
	case tgbot.OpDNSOff, tgbot.OpDNSLeak:
		if p.DNS == nil {
			return after, false
		}
		dns := *p.DNS
		if c.Op == tgbot.OpDNSOff {
			dns.Enabled = false
		} else {
			dns.LeakProof = c.Value == "on"
		}
		after.DNS = &dns
	default:
		return after, false
	}
	return after, true
}

// held says whether what goes to id is held back when its tunnels are down: the router's own rule, groups
// inside groups included.
func held(p *model.Profile, id string) bool {
	return model.ListKillSwitch(p, model.RoutingList{Outbound: id})
}

// listHeld is the same for a list, which may have several ways out or block by its own choice.
func listHeld(p *model.Profile, l *model.RoutingList) bool { return model.ListFailsClosed(p, *l) }

func listShut(p *model.Profile, l *model.RoutingList) bool {
	return l.Outbound == model.OutboundBlock || listHeld(p, l)
}

// shut says whether nothing sent to id can reach the provider by itself.
func shut(p *model.Profile, id string) bool { return id == model.OutboundBlock || held(p, id) }

// unprotects compares two profiles: whether b lets out something that a holds back. What cannot be read
// here (a rule set, a source not loaded yet) is taken to hold everything: the answer costs one question.
func unprotects(a, b *model.Profile) bool {
	for i := range a.Groups {
		if id := a.Groups[i].ID; held(a, id) && !held(b, id) {
			return true
		}
	}
	if a.DNS != nil && a.DNS.Enabled && (b.DNS == nil || !b.DNS.Enabled || dnsOpens(a.DNS, b.DNS)) {
		return true
	}
	restA, restB := defaultOutbound(a), defaultOutbound(b)
	if held(a, restA) && !shut(b, restB) {
		return true
	}
	anyHeld := held(a, restA)
	for i := range a.Rules {
		if r := &a.Rules[i]; !r.Disabled && !r.Default && held(a, r.Outbound) {
			anyHeld = true
			j := slices.IndexFunc(b.Rules, func(x model.Rule) bool { return x.ID == r.ID })
			if j < 0 || b.Rules[j].Disabled || !shut(b, b.Rules[j].Outbound) || !sameMatch(r, &b.Rules[j]) {
				return true
			}
		}
	}
	for i := range a.RoutingLists {
		if l := &a.RoutingLists[i]; listHeld(a, l) {
			anyHeld = true
			if letsGo(a, b, i, restB) || !everyDevice(l) && !sameDevices(a, b, l.ScopeGroups) {
				return true
			}
		}
	}
	return anyHeld && newClaims(a, b, held(a, restA))
}

// letsGo says whether b sends elsewhere, in the open, something that a's held list at had. What the list
// gives up falls to the lists that stood behind it before it falls to everything else: with "everything
// through the VPN" and one list that goes out directly, that list may be the one to take it.
func letsGo(a, b *model.Profile, at int, rest string) bool {
	l := &a.RoutingLists[at]
	now := b.RoutingListByID(l.ID)
	gone := now == nil || !now.Enabled
	if !gone && !listShut(b, now) {
		return true
	}
	lost, blind := listEntries(l)
	switch {
	case gone:
		if !shut(b, rest) {
			return true
		}
	case l.Source != now.Source || l.CIDRSource != now.CIDRSource || l.DomainSource != now.DomainSource ||
		!everyDevice(now) && (l.ScopeMode != now.ScopeMode || !sameSet(l.ScopeGroups, now.ScopeGroups)):
		blind = true
	default:
		kept := entrySet(now.Manual)
		lost, blind = slices.DeleteFunc(slices.Clone(l.Manual), func(s string) bool { return kept[s] || movedTo(a, b, at, s) }), false
	}
	if !blind && len(lost) == 0 {
		return false
	}
	if !shut(b, rest) {
		return true
	}
	return slices.ContainsFunc(b.RoutingLists, func(x model.RoutingList) bool { return opensBehind(a, b, at, &x, lost, blind) })
}

// opensBehind says whether x, a list of b that lets its traffic out, takes some of what the list a had at
// index at gave up. One that already stood before it had its say then, and loses nothing by this change.
func opensBehind(a, b *model.Profile, at int, x *model.RoutingList, lost []string, blind bool) bool {
	if !x.Enabled || listShut(b, x) {
		return false
	}
	if k := slices.IndexFunc(a.RoutingLists[:at], func(y model.RoutingList) bool { return y.ID == x.ID }); k >= 0 && a.RoutingLists[k].Enabled {
		return false
	}
	names, hidden := listEntries(x)
	return blind || hidden || overlap(lost, names)
}

// movedTo says whether the entry s that a's list at gave up is in another list of b that holds it, for
// every device, with no open list in between to take it first.
func movedTo(a, b *model.Profile, at int, s string) bool {
	for i := range b.RoutingLists {
		x := &b.RoutingLists[i]
		if x.Enabled && everyDevice(x) && listShut(b, x) && slices.Contains(x.Manual, s) {
			return true
		}
		if opensBehind(a, b, at, x, []string{s}, false) {
			return false
		}
	}
	return false
}

// dnsOpens says whether b, both being on, asks in the clear or lets devices ask past it where a did not.
func dnsOpens(a, b *model.DNSSettings) bool {
	if a.LeakProof && !b.LeakProof || a.Intercept && !b.Intercept ||
		a.InterceptRejectEncrypted && !b.InterceptRejectEncrypted || a.ServeClients && !b.ServeClients || a.ForwardRouter && !b.ForwardRouter {
		return true
	}
	return slices.ContainsFunc(b.Servers, func(n model.DNSServer) bool {
		if !n.Enabled || n.Type != "udp" && n.Type != "tcp" && n.Type != "local" {
			return false
		}
		return !slices.ContainsFunc(a.Servers, func(o model.DNSServer) bool { return o == n }) || n.Tag == b.Final && a.Final != b.Final
	})
}

// sameMatch says whether two rules take the same traffic, wherever they send it.
func sameMatch(x, y *model.Rule) bool {
	m := *y
	m.Outbound = x.Outbound
	return sameRule(x, &m)
}

// sameDevices says whether the device groups named hold the same devices in both profiles.
func sameDevices(a, b *model.Profile, groups []string) bool {
	of := func(p *model.Profile, id string) string {
		i := slices.IndexFunc(p.DeviceGroups, func(g model.DeviceGroup) bool { return g.ID == id })
		if i < 0 {
			return ""
		}
		return objectRev(p.DeviceGroups[i].Members)
	}
	return !slices.ContainsFunc(groups, func(id string) bool { return of(a, id) != of(b, id) })
}

func sameSet(x, y []string) bool {
	has := func(in []string) func(string) bool {
		return func(s string) bool { return !slices.Contains(in, s) }
	}
	return !slices.ContainsFunc(x, has(y)) && !slices.ContainsFunc(y, has(x))
}

// everyDevice says whether a list is for all devices rather than for some.
func everyDevice(l *model.RoutingList) bool { return l.ScopeMode == "" || l.ScopeMode == "all" }

// maxPairs bounds the comparison of two lists' entries; two lists longer than that are taken to overlap.
const maxPairs = 1 << 20

// newClaims says whether a list or a rule of b that lets its traffic out takes, before a held list gets
// to it, something it did not take in a. restHeld: everything no list names is held in a.
func newClaims(a, b *model.Profile, restHeld bool) bool {
	for i := range b.Rules {
		r := &b.Rules[i]
		if r.Disabled || r.Default || shut(b, r.Outbound) {
			continue
		}
		j := slices.IndexFunc(a.Rules, func(x model.Rule) bool { return x.ID == r.ID })
		if j < 0 || a.Rules[j].Disabled || shut(a, a.Rules[j].Outbound) || !sameRule(&a.Rules[j], r) {
			return true // a rule comes before every list
		}
	}
	for i := range b.RoutingLists {
		l := &b.RoutingLists[i]
		if !l.Enabled || listShut(b, l) {
			continue
		}
		at := slices.IndexFunc(a.RoutingLists, func(x model.RoutingList) bool { return x.ID == l.ID })
		was := at >= 0 && a.RoutingLists[at].Enabled && !listShut(a, &a.RoutingLists[at])
		all, blind := listEntries(l)
		added := all
		if was {
			old := &a.RoutingLists[at]
			had := entrySet(old.Manual)
			added = slices.DeleteFunc(slices.Clone(l.Manual), func(s string) bool { return had[s] })
			if l.Source == old.Source && l.CIDRSource == old.CIDRSource && l.DomainSource == old.DomainSource {
				blind = false
			}
		}
		if restHeld && (blind || len(added) > 0) {
			return true
		}
		for j := i + 1; j < len(b.RoutingLists); j++ {
			h := &b.RoutingLists[j]
			k := slices.IndexFunc(a.RoutingLists, func(x model.RoutingList) bool { return x.ID == h.ID })
			if !listHeld(b, h) || k < 0 || !listHeld(a, &a.RoutingLists[k]) {
				continue // not held, or not held before
			}
			claims, unread := added, blind
			if was && at > k { // it stood behind this list and now stands before it
				claims, unread = listEntries(l)
			}
			if !unread && len(claims) == 0 {
				continue
			}
			names, hidden := listEntries(h)
			if unread || hidden || overlap(claims, names) {
				return true
			}
		}
	}
	return false
}

func sameRule(x, y *model.Rule) bool { return objectRev(x) == objectRev(y) }

// listEntries is what a list holds. blind: it holds more, or other things, than can be read here.
func listEntries(l *model.RoutingList) (all []string, blind bool) {
	all = slices.Concat(l.Manual, l.CIDRCache, l.DomainCache)
	return all, l.Source != "" || l.CIDRSource != "" && len(l.CIDRCache) == 0 || l.DomainSource != "" && len(l.DomainCache) == 0
}

func entrySet(list []string) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, s := range list {
		m[s] = true
	}
	return m
}

// overlap says whether some address belongs to both sets of list entries: names by their endings, as the
// lists match them, addresses by their ranges. A name against a range counts too: where the name leads is
// not known here, and it may be into the range.
func overlap(x, y []string) bool {
	if len(x)*len(y) > maxPairs {
		return true
	}
	xd, xc := splitInline(x)
	yd, yc := splitInline(y)
	if len(xd) > 0 && len(yc) > 0 || len(xc) > 0 && len(yd) > 0 {
		return true
	}
	for i := range xd {
		xd[i] = strings.ToLower(xd[i])
	}
	for _, n := range yd {
		n = strings.ToLower(n)
		for _, m := range xd {
			if strings.HasSuffix(n, m) || strings.HasSuffix(m, n) {
				return true
			}
		}
	}
	nets := entryNets(xc)
	for _, n := range entryNets(yc) {
		for _, m := range nets {
			if n.Overlaps(m) {
				return true
			}
		}
	}
	return false
}

func entryNets(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if n, err := netip.ParsePrefix(s); err == nil {
			out = append(out, n)
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}
