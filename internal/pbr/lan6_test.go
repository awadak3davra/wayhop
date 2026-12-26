package pbr

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// lan6Profile sends everything but one device (the TV) by a kill-switched group, IPv6 included.
func lan6Profile() *model.Profile {
	p := nftListProfile()
	p.Groups[0].KillSwitch = true
	p.RoutingLists = p.RoutingLists[:1]
	p.DeviceGroups = []model.DeviceGroup{{ID: "tv", Name: "TV", Members: []model.DeviceMember{{MAC: "02:00:00:00:00:01", IP: "10.77.0.10"}}}}
	p.RoutingLists[0].Manual = []string{"0.0.0.0/0", "::/0"}
	p.RoutingLists[0].ScopeMode, p.RoutingLists[0].ScopeGroups = "except", []string{"tv"}
	return p
}

func lan6Hold() NamesHold {
	return NamesHold{Local: []GuardLocal{
		{Dev: "br-lan", Prefix: netip.MustParsePrefix("10.77.0.0/24"), House: true},
		{Dev: "br-lan", Prefix: netip.MustParsePrefix("2001:db8:1:1::/64"), House: true},
		{Dev: "eth1", Prefix: netip.MustParsePrefix("2001:db8:ffff::/64")},
	}}
}

// TestGuardLetsAnswersReachALANWithPublicIPv6: the device a kill-switched "everything" list leaves out goes
// by the provider, and the answer to its public IPv6 address matched the list (`ether saddr` of an answer
// is the provider's gateway, never the device) and was dropped. IPv4 never had it: the LAN is private.
func TestGuardLetsAnswersReachALANWithPublicIPv6(t *testing.T) {
	const accept = `oifname { "br-lan" } ip6 daddr 2000::/3 accept`
	compile := func(p *model.Profile) *Plan {
		pl, _, err := Compile(p, Options{ListEgresses: true})
		if err != nil {
			t.Fatal(err)
		}
		return pl
	}
	p := lan6Profile()
	lines := chainBody(t, compile(p).RenderNftGuardWith(lan6Hold()), GuardChain)
	at, drop := linePrefixIndex(lines, accept), linePrefixIndex(lines, "ether saddr != { 02:00:00:00:00:01 } ip6 daddr @")
	if at < 0 || drop < at {
		t.Errorf("the LAN accept is at %d, the list's rule at %d:\n%s", at, drop, strings.Join(lines, "\n"))
	}
	if strings.Contains(strings.Join(lines, "\n"), "eth1") {
		t.Errorf("the provider's device is accepted:\n%s", strings.Join(lines, "\n"))
	}

	// The same where the tunnel carries no IPv6 and the guard drops all of the list's (GuardV6Scoped).
	p = lan6Profile()
	p.RoutingLists[0].Outbound, p.RoutingLists[0].Candidates = "ru", []string{"ru", "grp-ru"}
	p.RoutingLists[0].Fastest = &model.FastestPolicy{Enabled: true}
	if pl := compile(p); len(pl.GuardV6Scoped) != 1 || linePrefixIndex(chainBody(t, pl.RenderNftGuardWith(lan6Hold()), GuardChain), accept) < 0 {
		t.Errorf("no LAN accept ahead of the uncarried IPv6 (%d zones)", len(pl.GuardV6Scoped))
	}

	// A list of single networks renders as before, whatever devices the LAN has.
	p = lan6Profile()
	p.RoutingLists[0].Manual = []string{"203.0.113.0/24", "2001:db8:5::/48"}
	if prog := compile(p).RenderNftGuardWith(lan6Hold()); strings.Contains(prog, "2000::/3") {
		t.Errorf("a narrow list got the LAN accept:\n%s", prog)
	}
}

// TestLANPublicIPv6StaysOnMain: a list that covers all of IPv6 also covers the LAN's delegated prefix, so a
// connection from outside to a home server, and one between two home segments, went into the tunnel.
func TestLANPublicIPv6StaysOnMain(t *testing.T) {
	p := nftListProfile()
	p.RoutingLists[0].Manual = []string{"0.0.0.0/0", "::/0"}
	pl, _, err := Compile(p, Options{ListEgresses: true})
	if err != nil {
		t.Fatal(err)
	}
	add, del := pl.RenderIP(Options{}), pl.RenderTeardown(Options{})
	for _, mark := range []string{"0x00020000", "0x00030000"} {
		rule := "to 2000::/3 fwmark " + mark + "/0x00ff0000 lookup main suppress_prefixlength 47 priority 146"
		if !slices.Contains(add, "ip -6 rule add "+rule) || !slices.Contains(del, "ip -6 rule del "+rule) {
			t.Errorf("%s has no rule for the LAN's prefix:\n%s", mark, strings.Join(add, "\n"))
		}
	}
	// Review must know the rule for WayHop's own.
	dump := "146:\tfrom all to 2000::/3 fwmark 0x20000/0xff0000 lookup main suppress_prefixlength 47\n"
	if f := ForeignRules(dump, Options{}, add); len(f) != 0 {
		t.Errorf("its own rule is reported as another's: %+v", f)
	}
	p.RoutingLists[0].Manual = []string{"2001:db8:5::/48"}
	if pl, _, err = Compile(p, Options{ListEgresses: true}); err != nil {
		t.Fatal(err)
	}
	if ip := strings.Join(pl.RenderIP(Options{}), "\n"); strings.Contains(ip, "2000::/3") {
		t.Errorf("a narrow list got the rule:\n%s", ip)
	}
}

// TestIpsetKillSwitchKeepsUncarriedIPv6: on KeeneticOS nothing but the marking chain and the backstop holds a
// kill-switched list, and the IPv6 of one whose first tunnel is IPv4-only was in neither: it went to the
// provider with the tunnel up.
func TestIpsetKillSwitchKeepsUncarriedIPv6(t *testing.T) {
	p := nftListProfile()
	p.RoutingLists = p.RoutingLists[1:]
	p.RoutingLists[0].Manual = []string{"149.154.160.0/20", "2001:db8:5::/48"}
	zoneV6 := func(onAllDown string, opt Options) (*Plan, []string) {
		p.RoutingLists[0].Fastest = &model.FastestPolicy{Enabled: true, OnAllDown: onAllDown}
		opt.ListEgresses = true
		pl, _, err := Compile(p, opt)
		if err != nil || len(pl.Zones) != 1 {
			t.Fatalf("%v: %+v", err, pl)
		}
		return pl, pl.Zones[0].V6
	}
	pl, v6 := zoneV6(model.OnAllDownBlock, Options{CollectDomainZones: true})
	if len(v6) != 1 || len(pl.KillSwitchBackstop(IpsetOptions{}).V6) != 1 {
		t.Errorf("KeeneticOS: the kill-switched IPv6 is in no zone (%v) or not in the backstop", v6)
	}
	if _, v6 := zoneV6(model.OnAllDownWAN, Options{CollectDomainZones: true}); len(v6) != 0 {
		t.Errorf("KeeneticOS: a list without a kill switch keeps %v", v6)
	}
	if pl, v6 := zoneV6(model.OnAllDownBlock, Options{}); len(v6) != 0 || len(pl.GuardV6) != 1 {
		t.Errorf("OpenWrt: %v in the zone, %v in the guard", v6, pl.GuardV6)
	}
}

// TestIpsetPlaneMasqueradesIPv6: a LAN client with a public address left the tunnel with that address and
// got no answer.
func TestIpsetPlaneMasqueradesIPv6(t *testing.T) {
	p := nftListProfile()
	p.RoutingLists = p.RoutingLists[:1]
	script := func() (string, string) {
		pl, _, err := Compile(p, Options{CollectDomainZones: true})
		if err != nil {
			t.Fatal(err)
		}
		io := IpsetOptions{WanIface: "eth3"}
		return pl.RenderIptablesScript(io), pl.RenderTeardownScript(Options{}, io)
	}
	if add, del := script(); strings.Contains(add+del, "ip6tables -t nat") {
		t.Error("an IPv4 plan has IPv6 NAT")
	}
	p.RoutingLists[0].Manual = append(p.RoutingLists[0].Manual, "2001:db8:5::/48")
	add, del := script()
	for _, dev := range []string{"awg1", "awg2"} { // the group may move to either
		rule := "POSTROUTING -o " + dev + " -m mark --mark 0x00020000/0x00ff0000 -j MASQUERADE 2>/dev/null || "
		if !strings.Contains(add, "|| ip6tables -t nat -A "+rule) || !strings.Contains(del, "ip6tables -t nat -D "+rule) {
			t.Errorf("no IPv6 masquerade on %s", dev)
		}
	}
}
