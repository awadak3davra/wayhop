package pbr

import (
	"strings"
	"testing"

	"wayhop/internal/model"
)

// A rule that names a source port is matched by the core by that port, so the packets it is about must
// enter the TUN with it: with a port of its own the core did not know a kill-switched packet and sent it by its
// default exit, the provider.
func TestASourcePortRuleKeepsItsPortInTheCore(t *testing.T) {
	p := model.Profile{Endpoints: ksEndpoints(),
		Groups: []model.Group{
			{ID: "kp", Name: "kp", Type: model.GroupFallback, KillSwitch: true, Members: []string{"proxy"}},
			{ID: "op", Name: "op", Type: model.GroupFallback, Members: []string{"proxy"}}},
		Rules: []model.Rule{
			{ID: "all", SourcePort: []int{27015}, Outbound: "kp"},
			{ID: "some", SourcePort: []int{5060, 31000}, IPCIDR: []string{"198.51.100.0/24"}, Outbound: "kp"},
			{ID: "named", SourcePort: []int{17000}, Domain: []string{"a.example"}, Outbound: "kp"},
			{ID: "open", SourcePort: []int{15000}, Outbound: "op"},
			{ID: "off", SourcePort: []int{16000}, Outbound: "op", Disabled: true}},
		RoutingLists: []model.RoutingList{{ID: "l", Name: "l", Enabled: true, Outbound: "kp", Manual: []string{"203.0.113.0/24", "b.example"}}}}
	pl, _, err := Compile(&p, Options{ListEgresses: true})
	if err != nil {
		t.Fatal(err)
	}
	pl.CoreTun = "wh-tun"
	var got []string
	for _, l := range strings.Split(nftChain(t, pl.RenderNftGuard(), guardPortsChain), "\n") {
		if l = strings.TrimSpace(l); strings.Contains(l, "sport") || strings.Contains(l, "@") {
			got = append(got, l)
		}
	}
	const ordinary = "meta nfproto ipv4 udp sport "
	want := []string{
		"meta l4proto { tcp, udp } th sport { 27015 } accept",
		"meta l4proto { tcp, udp } th sport { 5060, 31000 } ip daddr @wh_core_1_4 accept",
		"ip daddr @wh_core_2_4 jump ks_newport",
		"udp sport { 17000 } ip daddr @kn_rule_named_4 accept",
		"udp sport { 17000 } ip6 daddr @kn_rule_named_6 accept",
		"ip daddr @kn_l_4 jump ks_newport",
		"ip6 daddr @kn_l_6 jump ks_newport",
		"ip daddr @kn_rule_named_4 jump ks_newport",
		"ip6 daddr @kn_rule_named_6 jump ks_newport",
		"udp sport { 15000, 17000 } accept",
		ordinary + "{ 5060 } snat ip to ip saddr : 30000-32767",
		ordinary + "{ 31000 } snat ip to ip saddr : 32768-60999",
		ordinary + "10000-29999 snat ip to ip saddr : 30000-32767",
	}
	if len(got) < len(want) || strings.Join(got[:len(want)], "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
