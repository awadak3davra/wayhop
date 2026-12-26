package pbr

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// The promise of a kill switch belongs to the profile, not to the rules: no state of a valid profile may
// take a protected list or rule out of what the plan holds. protectedProfiles crosses what a list can be
// sent to with what it can hold and whom it can be limited to, and every destination of it must be held.

// ksTarget is where the list or rule goes: groups, its outbound or candidates, and its own policy.
type ksTarget struct {
	name       string
	groups     []model.Group
	outbound   string
	candidates []string
	fastest    *model.FastestPolicy
	core       bool // only the proxy core carries it
}

func ksTargets() []ksTarget {
	g := func(id string, ks bool, members ...string) model.Group {
		return model.Group{ID: id, Name: id, Type: model.GroupFallback, KillSwitch: ks, Members: members}
	}
	on := func(allDown string) *model.FastestPolicy {
		return &model.FastestPolicy{Enabled: true, OnAllDown: allDown}
	}
	off := &model.FastestPolicy{OnAllDown: model.OnAllDownBlock}
	ab := []string{"dual", "v4"}
	return []ksTarget{
		{name: "group", groups: []model.Group{g("k", true, "dual", "v4")}, outbound: "k"},
		{name: "group of one", groups: []model.Group{g("k", true, "v4")}, outbound: "k"},
		{name: "group, adopted", groups: []model.Group{g("k", true, "ext")}, outbound: "k"},
		{name: "group, proxy last", groups: []model.Group{g("k", true, "dual", "proxy")}, outbound: "k"},
		{name: "group, proxy first", groups: []model.Group{g("k", true, "proxy", "ext")}, outbound: "k"},
		{name: "group, proxy only", groups: []model.Group{g("k", true, "proxy")}, outbound: "k", core: true},
		{name: "outer only", groups: []model.Group{g("in", false, "dual"), g("k", true, "in", "v4")}, outbound: "k"},
		{name: "inner only", groups: []model.Group{g("k", true, "dual"), g("out", false, "k", "v4")}, outbound: "out"},
		{name: "inner only, proxy only", groups: []model.Group{g("k", true, "proxy"), g("out", false, "k")}, outbound: "out", core: true},
		{name: "same tunnel in an open group", groups: []model.Group{g("a", false, "dual"), g("k", true, "dual")}, outbound: "k"},
		{name: "tunnel, then its group", groups: []model.Group{g("k", true, "dual")}, candidates: []string{"dual", "k"}, fastest: on("")},
		{name: "tunnel, then a group", groups: []model.Group{g("k", true, "ext")}, candidates: []string{"dual", "k"}, fastest: on("")},
		{name: "tunnel, then a proxy group", groups: []model.Group{g("k", true, "proxy")}, candidates: []string{"dual", "k"}, fastest: on("")},
		{name: "proxy, then a group", groups: []model.Group{g("k", true, "dual")}, candidates: []string{"proxy", "k"}, fastest: on(""), core: true},
		{name: "tunnel, then a group, choice off", groups: []model.Group{g("k", true, "ext")}, candidates: []string{"dual", "k"}, fastest: off},
		{name: "tunnel, then a group, no choice", groups: []model.Group{g("k", true, "ext")}, candidates: []string{"v4", "k"}},
		{name: "keep under a kill switch", groups: []model.Group{g("k", true, "dual", "ext")}, outbound: "k", fastest: on(model.OnAllDownKeep)},
		{name: "block, two", candidates: ab, fastest: on(model.OnAllDownBlock)},
		{name: "block, one", outbound: "v4", fastest: on(model.OnAllDownBlock)},
		{name: "block, open group of one", groups: []model.Group{g("a", false, "ext")}, outbound: "a", fastest: on(model.OnAllDownBlock)},
		{name: "block, open group, proxy first", groups: []model.Group{g("a", false, "proxy", "dual")}, outbound: "a", fastest: on(model.OnAllDownBlock)},
		{name: "block, open group, proxy, then a group", groups: []model.Group{g("in", false, "ext"), g("a", false, "proxy", "in")}, outbound: "a", fastest: on(model.OnAllDownBlock)},
		{name: "block, tunnel and proxy", candidates: []string{"dual", "proxy"}, fastest: on(model.OnAllDownBlock)},
		{name: "block, proxy and tunnel", candidates: []string{"proxy", "dual"}, fastest: on(model.OnAllDownBlock), core: true},
		{name: "block, proxy", outbound: "proxy", fastest: on(model.OnAllDownBlock), core: true},
	}
}

func ksEndpoints() []model.Endpoint {
	awg := func(id string, addrs ...string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Enabled: true, Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG,
			Server: "203.0.113.7", Port: 51820, Params: map[string]any{"local_address": addrs, "private_key": "x", "peer_public_key": "y"}}
	}
	return []model.Endpoint{
		awg("dual", "10.77.0.2/32", "2001:db8:77::2/128"), awg("v4", "10.77.1.2/32"),
		{ID: "ext", Name: "ext", Enabled: true, Engine: model.EngineExternal, Params: map[string]any{"interface": "awg9"}},
		{ID: "proxy", Name: "proxy", Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "203.0.113.8", Port: 443,
			Params: map[string]any{"uuid": "00000000-0000-4000-8000-000000000000"}},
	}
}

const ksMAC, ksIP = "aa:bb:cc:dd:ee:ff", "192.0.2.10"

// heldFor says what holds destination dst for the device (its MAC, and its address of dst's family), or
// "" for nothing. The KeeneticOS plane refuses a scoped zone at Apply, which is as good as held.
func heldFor(pl *Plan, keenetic bool, dst, src netip.Addr, mac string) string {
	in := func(cidrs []string, a netip.Addr) bool {
		for _, c := range cidrs {
			if p, err := netip.ParsePrefix(c); err == nil && p.Contains(a) {
				return true
			}
		}
		return false
	}
	if keenetic {
		if len(pl.KillSwitchScopedZones()) > 0 {
			return "refused"
		}
		bs := pl.KillSwitchBackstop(IpsetOptions{})
		for _, p := range append(append([]netip.Prefix(nil), bs.V4...), bs.V6...) {
			if p.Contains(dst) {
				return "backstop"
			}
		}
		return ""
	}
	matches := func(z Zone) bool {
		if !in(append(append([]string(nil), z.V4...), z.V6...), dst) {
			return false
		}
		if !z.SrcScoped {
			return true
		}
		srcs := z.SrcV4
		if dst.Is6() {
			srcs = z.SrcV6
		}
		if z.SrcNegate {
			for _, m := range z.SrcMAC {
				if m == mac {
					return false
				}
			}
			return !in(srcs, src)
		}
		if len(z.SrcMAC) > 0 {
			return z.SrcMAC[0] == mac
		}
		return in(srcs, src)
	}
	for _, g := range pl.guardedZones() {
		if matches(g.zone) {
			return "guard"
		}
	}
	if dst.Is6() && in(pl.GuardV6, dst) {
		return "uncarried"
	}
	for _, z := range pl.GuardV6Scoped {
		if matches(z) {
			return "uncarried"
		}
	}
	for _, z := range pl.GuardCore {
		if matches(z) {
			return "core"
		}
	}
	return ""
}

func TestEveryProtectedDestinationIsHeld(t *testing.T) {
	planes := []struct {
		name     string
		keenetic bool
		opt      Options
	}{
		{"keenetic", true, Options{CollectDomainZones: true, ListEgresses: true}},
		{"hybrid", false, Options{ListEgresses: true}},
		{"fast", false, Options{ListEgresses: true, FastDNS: true}},
	}
	contents := []struct {
		name    string
		entries []string
	}{
		{"v4", []string{"198.51.100.0/24"}},
		{"v6", []string{"2001:db8:51::/48"}},
		{"both", []string{"198.51.100.0/24", "2001:db8:51::/48"}},
		{"names too", []string{"198.51.100.0/24", "2001:db8:51::/48", "example.com"}},
	}
	scopes := []struct {
		name, mode string
		member     *model.DeviceMember
	}{
		{"all", "", nil},
		{"only by mac", "only", &model.DeviceMember{MAC: ksMAC}},
		{"only by address", "only", &model.DeviceMember{IP: ksIP}},
		{"only by both", "only", &model.DeviceMember{MAC: ksMAC, IP: ksIP}},
		{"except another", "except", &model.DeviceMember{MAC: "00:11:22:33:44:55"}},
	}
	lost := map[string]int{}
	n := 0
	for _, tg := range ksTargets() {
		for _, c := range contents {
			for _, sc := range scopes {
				for _, asRule := range []bool{false, true} {
					if asRule && (tg.outbound == "" || tg.fastest != nil || sc.mode == "except") {
						continue
					}
					p := &model.Profile{Endpoints: ksEndpoints(), Groups: tg.groups}
					if sc.member != nil {
						p.DeviceGroups = []model.DeviceGroup{{ID: "dev", Name: "dev", Members: []model.DeviceMember{*sc.member}}}
					}
					rl := model.RoutingList{ID: "l", Name: "l", Enabled: true, Outbound: tg.outbound, Candidates: tg.candidates, Fastest: tg.fastest,
						Manual: c.entries, ScopeMode: sc.mode}
					if sc.member != nil {
						rl.ScopeGroups = []string{"dev"}
					}
					kind := "list"
					if asRule {
						kind = "rule"
						r := model.Rule{ID: "r", Outbound: tg.outbound, IPCIDR: c.entries[:min(2, len(c.entries))]}
						if c.name == "names too" {
							r.DomainSuffix = []string{"example.com"}
						}
						if sc.member != nil {
							if sc.member.MAC != "" {
								r.SourceMAC = []string{sc.member.MAC}
							} else {
								r.SourceIPCIDR = []string{sc.member.IP + "/32"}
							}
						}
						p.Rules = []model.Rule{r}
					} else {
						model.NormalizeRoutingList(p, &rl)
						p.RoutingLists = []model.RoutingList{rl}
					}
					if err := p.Validate(); err != nil {
						t.Fatalf("%s: %v", tg.name, err)
					}
					for _, pn := range planes {
						n++
						pl, _, err := Compile(p, pn.opt)
						if err != nil {
							t.Fatal(err)
						}
						for _, e := range c.entries[:min(2, len(c.entries))] {
							dst := netip.MustParsePrefix(e).Addr().Next()
							src := netip.MustParseAddr(ksIP)
							if dst.Is6() {
								if sc.name == "only by address" {
									continue // nothing tells this device's IPv6: Review says so
								}
								src = netip.MustParseAddr("2001:db8:1::10")
							}
							if heldFor(pl, pn.keenetic, dst, src, ksMAC) != "" {
								continue
							}
							if pn.keenetic && len(pl.KillSwitchCoreOnly()) > 0 {
								continue // the backstop cannot tell the core's traffic from a leak: Review says so
							}
							fam := "v4"
							if dst.Is6() {
								fam = "v6"
							}
							lost[fmt.Sprintf("%s, %s to %q, %s", pn.name, kind, tg.name, fam)]++
						}
					}
				}
			}
		}
	}
	keys := make([]string, 0, len(lost))
	for k, c := range lost {
		keys = append(keys, fmt.Sprintf("%s (%d)", k, c))
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		t.Errorf("%d compiles; nothing holds these:\n%s", n, strings.Join(keys, "\n"))
	}
}

// The addresses only the core carries leave by its TUN or a tunnel. The answer to a connection from
// outside and a direct list's own addresses pass; an ordinary tunnel list's mark does not open them.
func TestGuardHoldsTheAddressesOfACoreList(t *testing.T) {
	p := &model.Profile{Endpoints: ksEndpoints(),
		Groups: []model.Group{{ID: "k", Name: "k", Type: model.GroupFallback, KillSwitch: true, Members: []string{"proxy"}}},
		RoutingLists: []model.RoutingList{
			{ID: "l", Name: "l", Enabled: true, Outbound: "k", Manual: []string{"198.51.100.0/24", "2001:db8:51::/48", "example.com"}},
			{ID: "own", Name: "own", Enabled: true, Outbound: model.OutboundDirect, Manual: []string{"198.51.100.7"}},
			{ID: "open", Name: "open", Enabled: true, Outbound: "dual", Manual: []string{"198.51.100.8"}},
		},
		Rules: []model.Rule{
			{ID: "tv", Outbound: "k", SourceMAC: []string{ksMAC}},
			{ID: "mixed", Outbound: "k", IPCIDR: []string{"203.0.113.64/28"}, DomainSuffix: []string{"example.org"}},
			{ID: "port", Outbound: "k", IPCIDR: []string{"203.0.113.128/28"}, Port: []int{443}},
			{ID: "off", Outbound: "k", DomainSuffix: []string{"example.net"}, Disabled: true},
		}}
	pl, _, err := Compile(p, Options{ListEgresses: true})
	if err != nil {
		t.Fatal(err)
	}
	pl.CoreTun = "wh-tun"
	guard := pl.RenderNftGuard()
	chain := nftChain(t, guard, guardCoreChain)
	if !strings.Contains(chain, "wh-tun") || !strings.Contains(chain, "ct direction reply accept") || !strings.HasSuffix(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(chain), "}")), "counter drop") {
		t.Errorf("verdict chain:\n%s", chain)
	}
	wan, open := nftEgress(t, pl, model.OutboundDirect), nftEgress(t, pl, "dual")
	if !strings.Contains(chain, "== "+hexMark(wan.Mark)+" accept") || strings.Contains(chain, hexMark(open.Mark)) {
		t.Errorf("only the direct mark opens the hold:\n%s", chain)
	}
	forward := nftChain(t, guard, GuardChain)
	for _, want := range []string{"ip daddr @wh_core_", "ip6 daddr @wh_core_", "ether saddr " + ksMAC + " jump ks_core"} {
		if !strings.Contains(strings.ReplaceAll(strings.ReplaceAll(forward, "{ ", ""), " }", ""), want) {
			t.Errorf("no %q in\n%s", want, forward)
		}
	}
	if !strings.Contains(guard, "203.0.113.64/28") || strings.Contains(guard, "203.0.113.128/28") {
		t.Error("a rule's addresses beside its names are held; with a port only what is learned of it is")
	}
	for _, n := range pl.GuardNameSets {
		if n.ID == "off" {
			t.Error("a rule that is switched off arms the names hold")
		}
	}
	if off := pl.KillSwitchOffPlan(); off == nil || !strings.Contains(off.RenderNftGuard(), "wh_core_1") {
		t.Error("routing off lets the core's addresses go")
	}
}

// A block does not depend on how many other lists are in fastest mode.
func TestListBlockHoldsPastTheLimit(t *testing.T) {
	p := &model.Profile{Endpoints: ksEndpoints()}
	for i := 0; i <= model.MaxFastestLists; i++ {
		rl := model.RoutingList{ID: fmt.Sprintf("l%02d", i), Enabled: true, Outbound: "dual", Candidates: []string{"dual", "v4"},
			Manual: []string{fmt.Sprintf("198.51.100.%d", i)}, Fastest: &model.FastestPolicy{Enabled: true}}
		if i == model.MaxFastestLists {
			rl.Candidates, rl.Fastest.OnAllDown = nil, model.OnAllDownBlock
		}
		p.RoutingLists = append(p.RoutingLists, rl)
	}
	pl, _, err := Compile(p, Options{ListEgresses: true})
	if err != nil {
		t.Fatal(err)
	}
	last := model.ListEgressTag(fmt.Sprintf("l%02d", model.MaxFastestLists))
	if e := nftEgress(t, pl, last); !e.FailClosed {
		t.Fatalf("%+v", e)
	}
}
