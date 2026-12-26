package pbr

import (
	"fmt"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// The core picks one exit per client address and port. The kill-switched addresses and names it carries get
// ports of their own on the way into its TUN; everything else keeps the app's port, unless it is one of those.
func TestKillSwitchedUDPHasItsOwnPortInTheCore(t *testing.T) {
	list := func(id, out string, manual ...string) model.RoutingList {
		return model.RoutingList{ID: id, Name: id, Enabled: true, Outbound: out, Manual: manual}
	}
	scoped := list("l", "kp", "198.51.100.0/24")
	scoped.ScopeMode, scoped.ScopeGroups = "only", []string{"ip"}
	byMAC, both := scoped, scoped
	byMAC.ScopeGroups, both.ScopeGroups = []string{"mac"}, []string{"both"}
	const own = " jump ks_newport"
	for name, c := range map[string]struct {
		list model.RoutingList
		want []string
	}{
		"proxy with a kill switch":  {list("l", "kp", "198.51.100.0/24", "2001:db8::/32"), []string{"ip daddr @wh_core_0_4" + own, "ip6 daddr @wh_core_0_6" + own}},
		"for one device":            {scoped, []string{"ip saddr @wh_core_0_s4 ip daddr @wh_core_0_4" + own}},
		"for a device by MAC":       {byMAC, nil}, // the core never gets it
		"by MAC and address":        {both, []string{"ip saddr @wh_core_1_s4 ip daddr @wh_core_1_4" + own}},
		"names":                     {list("l", "kp", "example.com"), []string{"ip daddr @kn_l_4" + own, "ip6 daddr @kn_l_6" + own}},
		"proxy, no kill switch":     {list("l", "op", "198.51.100.0/24"), nil},
		"tunnel with a kill switch": {list("l", "kt", "198.51.100.0/24"), nil},
	} {
		p := model.Profile{RoutingLists: []model.RoutingList{c.list}, Endpoints: ksEndpoints(),
			Groups: []model.Group{
				{ID: "kp", Name: "kp", Type: model.GroupFallback, KillSwitch: true, Members: []string{"proxy"}},
				{ID: "op", Name: "op", Type: model.GroupFallback, Members: []string{"proxy"}},
				{ID: "kt", Name: "kt", Type: model.GroupFallback, KillSwitch: true, Members: []string{"dual"}}},
			DeviceGroups: []model.DeviceGroup{{ID: "ip", Name: "ip", Members: []model.DeviceMember{{IP: "10.0.0.5"}}},
				{ID: "mac", Name: "mac", Members: []model.DeviceMember{{MAC: "02:00:00:00:00:01"}}},
				{ID: "both", Name: "both", Members: []model.DeviceMember{{MAC: "02:00:00:00:00:01", IP: "10.0.0.5"}}}}}
		pl, _, err := Compile(&p, Options{ListEgresses: true})
		if err != nil {
			t.Fatal(err)
		}
		if guard := pl.RenderNftGuard(); strings.Contains(guard, guardPortsChain) {
			t.Errorf("%s: no TUN, no port to change:\n%s", name, guard)
		}
		pl.CoreTun = "wh-tun"
		var got []string
		if guard := pl.RenderNftGuard(); strings.Contains(guard, "chain "+guardPortsChain) {
			body := nftChain(t, guard, guardPortsChain)
			if !strings.Contains(body, "oifname != \"wh-tun\" return") {
				t.Errorf("%s: not limited to the TUN:\n%s", name, body)
			}
			for _, l := range strings.Split(body, "\n") {
				if strings.Contains(l, " jump ") {
					got = append(got, strings.TrimSpace(l))
				}
			}
			newPortRule(t, nftChain(t, guard, guardNewPortChain))
			// Last, so that only what no list or rule claimed meets it.
			if !strings.HasSuffix(strings.TrimRight(body, " \t\n}"), "\t\tmeta nfproto ipv4 udp sport 10000-29999 snat ip to ip saddr : 30000-32767\n"+
				"\t\tmeta nfproto ipv6 udp sport 10000-29999 snat ip6 to ip6 saddr : 30000-32767") {
				t.Errorf("%s: ordinary traffic may sit on a port kept for the kill-switched:\n%s", name, body)
			}
		}
		if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("%s:\ngot  %q\nwant %q", name, got, c.want)
		}
	}
}

// newPortRule: the kernel leaves a source port that is already inside the range snat is given
// (nf_nat_core.c, get_unique_tuple), so no port may meet a rule whose range holds it: an app bound to
// 20000 would keep its port, and the core's session of its ordinary traffic with it.
func newPortRule(t *testing.T, body string) {
	t.Helper()
	for _, fam := range []string{"ipv4", "ipv6"} {
		for _, sport := range []int{1, 9999, 10000, 15000, 19999, 20000, 25000, 29999, 30000, 51413, 65535} {
			moved := false
			for _, l := range strings.Split(body, "\n") {
				head, to, ok := strings.Cut(strings.TrimSpace(l), " snat ")
				if !ok || !strings.HasPrefix(head, "meta nfproto "+fam+" ") {
					continue
				}
				if _, only, ok := strings.Cut(head, "udp sport "); ok && !inPortRange(t, only, sport) {
					continue
				}
				_, ports, _ := strings.Cut(to, " saddr : ")
				if moved = !inPortRange(t, ports, sport); !moved {
					t.Errorf("%s source port %d keeps its place in %s:\n%s", fam, sport, ports, body)
				}
				break
			}
			if !moved {
				t.Errorf("%s source port %d gets no other port:\n%s", fam, sport, body)
			}
		}
	}
}

func inPortRange(t *testing.T, r string, port int) bool {
	t.Helper()
	var lo, hi int
	if _, err := fmt.Sscanf(r, "%d-%d", &lo, &hi); err != nil {
		t.Fatalf("port range %q: %v", r, err)
	}
	return port >= lo && port <= hi
}
