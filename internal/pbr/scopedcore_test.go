package pbr

import (
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// The core has no matcher for a MAC address. In hybrid mode it took such a device's TCP before the marks
// could route it, and sent everything of the device's it had no rule for to the provider.
func TestDeviceKnownByMACIsNotLeftToTheCore(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	only := func(id, out string, groups ...string) model.RoutingList {
		return model.RoutingList{ID: id, Name: id, Enabled: true, Outbound: out, Manual: []string{"198.51.100.0/24"}, ScopeMode: "only", ScopeGroups: groups}
	}
	rule := func(r model.Rule) model.Profile {
		r.ID, r.Outbound = "r", "kp"
		return model.Profile{Rules: []model.Rule{r}}
	}
	lists := func(l ...model.RoutingList) model.Profile { return model.Profile{RoutingLists: l} }
	drop := "ether saddr { " + mac + " } "
	for _, c := range []struct {
		name   string
		p      model.Profile
		missed []string // the drops ahead of the core's redirect
		keep   int      // the connections kept out of it: lines of wr_keep
		guard  int      // the same in the guard, for the time the core runs without the plane: lines of ks_keep
	}{
		{"list at a kill-switched proxy", lists(only("l", "kp", "mac")), []string{drop + "ip daddr @wh_core_0_4 counter drop"}, 0, 0},
		{"device known both ways", lists(only("l", "kp", "both")), []string{drop + "ip saddr != { 10.0.0.5/32 } ip daddr @wh_core_0_4 counter drop"}, 0, 0},
		{"device known by address", lists(only("l", "kp", "ip")), nil, 0, 0},
		{"no kill switch", lists(only("l", "op", "mac")), nil, 0, 0},
		{"rule for the whole device", rule(model.Rule{SourceMAC: []string{mac}}), []string{drop + "meta pkttype host counter drop"}, 0, 0},
		{"rule the core has a matcher of", rule(model.Rule{SourceMAC: []string{mac}, IPCIDR: []string{"198.51.100.0/24"}}), nil, 0, 0},
		{"tunnel list by MAC", lists(only("l", "kt", "mac")), nil, 2, 2},
		{"tunnel list by address", lists(only("l", "kt", "ip")), nil, 2, 0},
		{"direct list by MAC", lists(only("l", model.OutboundDirect, "mac")), nil, 2, 0},
		{"block list by MAC", lists(only("l", model.OutboundBlock, "mac")), nil, 2, 2},
		{"block list by address: the core refuses it at once", lists(only("l", model.OutboundBlock, "ip")), nil, 0, 0},
		{"tunnel list for everyone", lists(model.RoutingList{ID: "l", Name: "l", Enabled: true, Outbound: "kt", Manual: []string{"198.51.100.0/24"}}), nil, 0, 0},
	} {
		p := c.p
		p.Endpoints = ksEndpoints()
		p.Groups = []model.Group{
			{ID: "kp", Name: "kp", Type: model.GroupFallback, KillSwitch: true, Members: []string{"proxy"}},
			{ID: "op", Name: "op", Type: model.GroupFallback, Members: []string{"proxy"}},
			{ID: "kt", Name: "kt", Type: model.GroupFallback, KillSwitch: true, Members: []string{"dual"}}}
		p.DeviceGroups = []model.DeviceGroup{
			{ID: "mac", Name: "mac", Members: []model.DeviceMember{{MAC: mac}}},
			{ID: "ip", Name: "ip", Members: []model.DeviceMember{{IP: "10.0.0.5"}}},
			{ID: "both", Name: "both", Members: []model.DeviceMember{{MAC: mac, IP: "10.0.0.5"}}}}
		pl, _, err := Compile(&p, Options{ListEgresses: true})
		if err != nil {
			t.Fatal(err)
		}
		if nft := pl.RenderNft(); strings.Contains(nft, "chain wr_keep") {
			t.Errorf("%s: no TUN, nothing to keep out of:\n%s", c.name, nft)
		}
		if guard := pl.RenderNftGuard(); strings.Contains(guard, guardKeepChain) {
			t.Errorf("%s: no TUN, nothing for the guard to keep out of:\n%s", c.name, guard)
		}
		pl.CoreTun = "wh-tun"
		var missed []string
		if guard := pl.RenderNftGuard(); strings.Contains(guard, "chain "+guardMissedChain) {
			for _, l := range strings.Split(nftChain(t, guard, guardMissedChain), "\n") {
				if l = strings.TrimSpace(l); strings.HasSuffix(l, "drop") {
					missed = append(missed, l)
				}
			}
		}
		if !slices.Equal(missed, c.missed) {
			t.Errorf("%s: dropped ahead of the core: %q, want %q", c.name, missed, c.missed)
		}
		if n := strings.Count(pl.RenderNftGuard(), " dnat ip"); n != c.guard {
			t.Errorf("%s: the guard keeps a connection from the core by %d lines, want %d", c.name, n, c.guard)
		}
		nft := pl.RenderNft()
		if n := strings.Count(nft, " dnat ip") - strings.Count(nftChain(t, nft, "wr_dns_out"), " dnat ip"); n != c.keep {
			t.Errorf("%s: %d lines keep a connection from the core, want %d", c.name, n, c.keep)
		}
	}
}

// What a list or rule above the device's own one sends through the core for everyone, the core sends for
// this device too: only the rest of the device's own list is dropped ahead of it.
func TestAListAboveKeepsADeviceKnownByMAC(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	list := func(id, out, scope string, manual ...string) model.RoutingList {
		rl := model.RoutingList{ID: id, Name: id, Enabled: true, Outbound: out, Manual: manual}
		if scope != "" {
			rl.ScopeMode, rl.ScopeGroups = "only", []string{scope}
		}
		return rl
	}
	mine := list("mine", "kp", "mac", "198.51.100.0/24", "2001:db8::/32")
	const drop4, drop6 = "ether saddr { " + mac + " } ip daddr @%s_4 counter drop", "ether saddr { " + mac + " } ip6 daddr @%s_6 counter drop"
	drops := func(zone string) []string {
		return []string{strings.Replace(drop4, "%s", zone, 1), strings.Replace(drop6, "%s", zone, 1)}
	}
	accept4 := "ether saddr { " + mac + " } ip daddr { 198.51.100.64/26 } accept"
	for name, c := range map[string]struct {
		p    model.Profile
		want []string
	}{
		"an open proxy's list above": {model.Profile{RoutingLists: []model.RoutingList{list("a", "op", "", "198.51.100.64/26", "203.0.113.0/24"), mine}},
			append([]string{accept4}, drops("wh_core_0")...)},
		"a kill-switched one, and both families": {model.Profile{RoutingLists: []model.RoutingList{list("a", "kp", "", "198.51.100.64/26", "2001:db8:1::/48"), mine}},
			append([]string{accept4, "ether saddr { " + mac + " } ip6 daddr { 2001:db8:1::/48 } accept"}, drops("wh_core_1")...)},
		"below":                  {model.Profile{RoutingLists: []model.RoutingList{mine, list("a", "op", "", "198.51.100.64/26")}}, drops("wh_core_0")},
		"for another device":     {model.Profile{RoutingLists: []model.RoutingList{list("a", "op", "ip", "198.51.100.64/26"), mine}}, drops("wh_core_0")},
		"by a tunnel":            {model.Profile{RoutingLists: []model.RoutingList{list("a", "kt", "", "198.51.100.64/26"), mine}}, drops("wh_core_0")}, // the plane marks it
		"switched off":           {model.Profile{RoutingLists: []model.RoutingList{func() model.RoutingList { l := list("a", "op", "", "198.51.100.64/26"); l.Enabled = false; return l }(), mine}}, drops("wh_core_0")},
		"a rule, one port of it": {model.Profile{Rules: []model.Rule{{ID: "a", IPCIDR: []string{"198.51.100.64/26"}, Port: []int{443}, Outbound: "op"}}, RoutingLists: []model.RoutingList{mine}}, drops("wh_core_0")},
		"a rule above the whole device": {model.Profile{Rules: []model.Rule{{ID: "a", IPCIDR: []string{"198.51.100.64/26"}, Outbound: "op"}, {ID: "b", SourceMAC: []string{mac}, Outbound: "kp"}}},
			[]string{accept4, "ether saddr { " + mac + " } meta pkttype host counter drop"}},
	} {
		p := c.p
		p.Endpoints = ksEndpoints()
		p.Groups = []model.Group{
			{ID: "kp", Name: "kp", Type: model.GroupFallback, KillSwitch: true, Members: []string{"proxy"}},
			{ID: "op", Name: "op", Type: model.GroupFallback, Members: []string{"proxy"}},
			{ID: "kt", Name: "kt", Type: model.GroupFallback, KillSwitch: true, Members: []string{"dual"}}}
		p.DeviceGroups = []model.DeviceGroup{
			{ID: "mac", Name: "mac", Members: []model.DeviceMember{{MAC: mac}}},
			{ID: "ip", Name: "ip", Members: []model.DeviceMember{{IP: "10.0.0.5"}}}}
		pl, _, err := Compile(&p, Options{ListEgresses: true})
		if err != nil {
			t.Fatal(err)
		}
		pl.CoreTun = "wh-tun"
		var got []string
		for _, l := range strings.Split(nftChain(t, pl.RenderNftGuard(), guardMissedChain), "\n") {
			if l = strings.TrimSpace(l); strings.HasPrefix(l, "ether saddr") {
				got = append(got, l)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s:\ngot  %q\nwant %q", name, got, c.want)
		}
	}
}
