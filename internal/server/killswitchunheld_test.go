package server

import (
	"slices"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

func unheldItems(fs []PlanFinding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID+" "+f.Item)
	}
	return out
}

// What the kernel cannot hold is said before Apply, and only that.
func TestReviewNamesWhatAKillSwitchDoesNotHold(t *testing.T) {
	p := unheldProfile()
	p.DeviceGroups = []model.DeviceGroup{
		{ID: "tv", Members: []model.DeviceMember{{IP: "192.0.2.10"}, {MAC: "aa:bb:cc:dd:ee:ff", IP: "192.0.2.11"}}},
		{ID: "pc", Members: []model.DeviceMember{{MAC: "00:11:22:33:44:55"}}}}
	list := func(id, out, scope string, entries ...string) model.RoutingList {
		rl := model.RoutingList{ID: id, Name: id, Enabled: true, Outbound: out, Manual: entries}
		if scope != "" {
			rl.ScopeMode, rl.ScopeGroups = "only", []string{scope}
		}
		return rl
	}
	p.RoutingLists = []model.RoutingList{
		list("kernel", "k", "", "198.51.100.0/24"),
		list("proxied", "kpx", "", "198.51.100.0/24"),
		list("tv6", "k", "tv", "2001:db8::/32"),
		list("tv4", "k", "tv", "198.51.100.0/24"),
		list("pc6", "k", "pc", "2001:db8::/32"),
		list("open", "nl", "tv", "2001:db8::/32"),
	}
	p.Rules = []model.Rule{{ID: "rest", Default: true, Outbound: "k"}, {ID: "src", Outbound: "k", SourceIPCIDR: []string{"192.0.2.10/32"}}}
	for _, c := range []struct {
		p    platform.Platform
		mode string
		want []string
	}{
		{platform.OpenWrt, "hybrid", []string{findingDefaultUnheld + " rest", findingDeviceV4Only + " tv6", findingDeviceV4Only + " src"}},
		{platform.Keenetic, "hybrid", []string{findingDefaultUnheld + " rest"}}, // the proxied list has a TUN of the core's
		{platform.Keenetic, "tun", nil}, // refused as a whole
		{platform.OpenWrt, "tun", []string{findingDefaultUnheld + " rest", findingModeUnheld + " kernel", findingModeUnheld + " proxied",
			findingModeUnheld + " tv6", findingModeUnheld + " tv4", findingModeUnheld + " pc6", findingModeUnheld + " src"}},
	} {
		if got := unheldItems(killSwitchUnheld(c.p, c.mode, p, nil)); !slices.Equal(got, c.want) {
			t.Errorf("%s %s:\n got %v\nwant %v", c.p, c.mode, got, c.want)
		}
	}
}

// KeeneticOS: what no plane holds behind a kill switch refuses the Apply, it does not go to the provider.
func TestKeeneticReviewRefusesAKillSwitchNothingHolds(t *testing.T) {
	p := unheldProfile()
	p.RoutingLists = []model.RoutingList{
		{ID: "srs", Name: "srs", Enabled: true, Outbound: "kpx", Source: "https://lists.example/a.srs"},
		{ID: "open", Name: "open", Enabled: true, Outbound: "nl", Source: "https://lists.example/a.srs"},
		{ID: "held", Name: "held", Enabled: true, Outbound: "kpx", Manual: []string{"198.51.100.0/24"}}}
	p.Rules = []model.Rule{{ID: "site", GeoSite: []string{"example"}, Outbound: "kpx"}}
	got := killSwitchUnheld(platform.Keenetic, "hybrid", p, nil)
	if items := unheldItems(got); !slices.Equal(items, []string{findingCoreOnly + " site", findingCoreOnly + " srs"}) {
		t.Fatalf("named: %v", items)
	}
	for _, f := range foldFindings(got, nil) {
		if !f.hard() {
			t.Errorf("does not refuse the Apply: %+v", f)
		}
	}
}

// The core has no matcher for a MAC address: what it carries for such a device it never sees as the list's.
func TestReviewNamesADeviceTheCoreCannotTell(t *testing.T) {
	p := unheldProfile()
	p.DeviceGroups = []model.DeviceGroup{
		{ID: "mac", Members: []model.DeviceMember{{MAC: "aa:bb:cc:dd:ee:ff"}}},
		{ID: "both", Members: []model.DeviceMember{{MAC: "00:11:22:33:44:55", IP: "192.0.2.11"}}}}
	for _, scope := range []string{"mac", "both"} {
		for _, out := range []string{"kpx", "k", "px"} {
			p.RoutingLists = append(p.RoutingLists, model.RoutingList{ID: scope + "-" + out, Name: scope + "-" + out, Enabled: true, Outbound: out,
				Manual: []string{"198.51.100.0/24"}, ScopeMode: "only", ScopeGroups: []string{scope}})
		}
	}
	mac := []string{"aa:bb:cc:dd:ee:ff"}
	p.Rules = []model.Rule{{ID: "all", Outbound: "kpx", SourceMAC: mac}, {ID: "dest", Outbound: "kpx", SourceMAC: mac, IPCIDR: []string{"203.0.113.0/24"}}}
	var got []string
	for _, f := range killSwitchUnheld(platform.OpenWrt, "hybrid", p, nil) {
		if f.ID == findingDeviceMACOnly {
			got = append(got, f.Item)
		}
	}
	if slices.Sort(got); !slices.Equal(got, []string{"all", "mac-kpx"}) {
		t.Errorf("named: %v", got)
	}
}

// KeeneticOS runs a plain WireGuard connection itself, so a list there has a zone to review.
func TestKeeneticKillSwitchReviewKnowsNDMTunnels(t *testing.T) {
	p := unheldProfile()
	p.RoutingLists = []model.RoutingList{{ID: "names", Name: "names", Enabled: true, Outbound: "kwg", Manual: []string{"example.com"}}}
	devices := map[string]string{"wg": "nwg3"}
	if got := findingsBySetting(keeneticKillSwitchPreflight(config.Config{}, *p, true, devices)); got[findingKillSwitchIntercept+":names"].Setting == "" {
		t.Errorf("a kill-switched list of names without DNS interception passes Review: %v", got)
	}
	if got := killSwitchUnheld(platform.Keenetic, "hybrid", p, devices); len(got) != 0 {
		t.Errorf("the kernel carries it: %v", unheldItems(got))
	}
}

// The kill switch wins over a direct member, and Review says so.
func TestReviewNamesADirectMemberUnderAKillSwitch(t *testing.T) {
	p := unheldProfile()
	p.Groups = append(p.Groups, model.Group{ID: "free", Name: "free", Type: model.GroupFallback, Members: []string{"nl", "direct"}})
	p.Groups[0].Members = []string{"nl", "direct"}
	for _, os := range []platform.Platform{platform.OpenWrt, platform.Keenetic} {
		if got := unheldItems(killSwitchUnheld(os, "hybrid", p, nil)); !slices.Equal(got, []string{findingDirectMember + " k"}) {
			t.Errorf("%s: %v", os, got)
		}
	}
	folded := foldFindings(killSwitchUnheld(platform.OpenWrt, "hybrid", p, nil), nil)
	if len(folded) != 1 || folded[0].AckRequired || folded[0].Remedy == "" || !slices.Equal(folded[0].Items, []string{"k"}) {
		t.Errorf("folded: %+v", folded)
	}
}
