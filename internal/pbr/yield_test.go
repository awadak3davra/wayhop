package pbr

import (
	"net/netip"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// A wide direct list below a list the core carries took its addresses past the core: the plane marked them
// for the provider and the TUN left them out, with everything running and nothing said.
func TestDirectListLeavesTheCoreItsAddresses(t *testing.T) {
	list := func(id, out string, entries ...string) model.RoutingList {
		return model.RoutingList{ID: id, Name: id, Enabled: true, Outbound: out, Manual: entries}
	}
	secret := list("secret", "k", "198.51.100.64/26", "2001:db8:51:1::/64")
	wide := list("wide", model.OutboundDirect, "198.51.100.0/24", "203.0.113.0/24", "2001:db8:51::/48")
	for _, c := range []struct {
		name   string
		member string
		lists  []model.RoutingList
		dst    map[string]bool // whether the plane sends it to the provider
	}{
		{"above", "proxy", []model.RoutingList{secret, wide}, map[string]bool{
			"198.51.100.63": true, "198.51.100.64": false, "198.51.100.127": false, "198.51.100.128": true, "203.0.113.5": true,
			"2001:db8:51::1": true, "2001:db8:51:1::1": false, "2001:db8:51:2::1": true}},
		{"below: the direct list goes first", "proxy", []model.RoutingList{wide, secret}, map[string]bool{"198.51.100.64": true, "2001:db8:51:1::1": true}},
		{"the same range", "proxy", []model.RoutingList{list("secret", "k", "198.51.100.0/24"), wide}, map[string]bool{"198.51.100.1": false, "203.0.113.5": true}},
		{"direct inside it", "proxy", []model.RoutingList{list("secret", "k", "198.51.0.0/16"), wide}, map[string]bool{"198.51.100.1": true}},
	} {
		for i, opt := range []Options{{ListEgresses: true}, {ListEgresses: true, CollectDomainZones: true},
			{ListEgresses: true}, {ListEgresses: true, CollectDomainZones: true}, {ListEgresses: true, FastDNS: true}} {
			p := &model.Profile{Endpoints: ksEndpoints(), RoutingLists: c.lists,
				Groups: []model.Group{{ID: "k", Name: "k", Type: model.GroupFallback, KillSwitch: i < 2, Members: []string{c.member}}}}
			pl, _, err := Compile(p, opt)
			if err != nil {
				t.Fatal(err)
			}
			for dst, want := range c.dst {
				got := false
				for _, z := range pl.Zones {
					for _, cidr := range append(append([]string(nil), z.V4...), z.V6...) {
						if q := netip.MustParsePrefix(cidr); z.EgressTag == model.OutboundDirect && q.Contains(netip.MustParseAddr(dst)) {
							got = true
						}
					}
				}
				if got != want {
					t.Errorf("%s (kill switch %v, %+v): %s to the provider: %v, want %v", c.name, i < 2, opt, dst, got, want)
				}
			}
		}
	}
}

// Single addresses of a large feed inside one wide range would leave the direct list in hundreds of
// thousands of pieces: without a kill switch it keeps them, and says so.
func TestDirectListIsNotCutToPieces(t *testing.T) {
	var feed []string
	for i := range 4000 {
		feed = append(feed, netip.AddrFrom4([4]byte{100, 64 + byte(i%64), byte(i / 64), 1}).String())
	}
	for _, kill := range []bool{false, true} {
		p := &model.Profile{Endpoints: ksEndpoints(), RoutingLists: []model.RoutingList{
			{ID: "feed", Name: "feed", Enabled: true, Outbound: "k", Manual: feed},
			{ID: "wide", Name: "wide", Enabled: true, Outbound: model.OutboundDirect, Manual: []string{"100.64.0.0/10"}}},
			Groups: []model.Group{{ID: "k", Name: "k", Type: model.GroupFallback, KillSwitch: kill, Members: []string{"proxy"}}}}
		pl, warns, err := Compile(p, Options{ListEgresses: true})
		if err != nil {
			t.Fatal(err)
		}
		n, said := 0, false
		for _, z := range pl.Zones {
			if z.EgressTag == model.OutboundDirect {
				n += len(z.V4)
			}
		}
		for _, w := range warns {
			said = said || w.Scope == "wide" && strings.Contains(w.Msg, "they go directly")
		}
		if whole := n == 1; whole == kill || said == kill {
			t.Errorf("kill switch %v: the direct list has %d prefixes, said so: %v", kill, n, said)
		}
	}
}
