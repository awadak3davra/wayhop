package pbr

import (
	"strings"
	"testing"

	"wayhop/internal/model"
)

// inboundGuardProfile routes everything (0.0.0.0/0) and a peer's /32 through a tunnel: the shape in
// which a port forward's traffic, and the replies of a LAN server a listed peer reaches, were marked.
func inboundGuardProfile() *model.Profile {
	return &model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "awg", Engine: model.EngineExternal, Enabled: true, Server: "203.0.113.31", Params: map[string]any{"interface": "nwg5"}},
		},
		Groups: []model.Group{{ID: "grp-awg", Type: model.GroupURLTest, Members: []string{"awg"}}},
		RoutingLists: []model.RoutingList{
			{ID: "all", Enabled: true, Outbound: "grp-awg", Manual: []string{"0.0.0.0/0"}},
		},
	}
}

// The guard sits after the restore and ahead of every zone rule, in both families, in the restore
// commit and in its rule-by-rule fallback alike; the teardown's flush of the chain takes it with the
// rest, and a re-render is byte-identical.
func TestIptablesInboundGuardOrder(t *testing.T) {
	pl, _, err := Compile(dualLANProfile(), Options{CollectDomainZones: true})
	if err != nil {
		t.Fatal(err)
	}
	io := IpsetOptions{WanIface: "ppp0"}
	script := pl.RenderIptablesScript(io)
	if again := pl.RenderIptablesScript(io); again != script {
		t.Fatal("the script is not stable across renders")
	}
	restore := "-j CONNMARK --restore-mark --nfmask 0x00ff0000 --ctmask 0x00ff0000"
	reply := "-m conntrack --ctdir REPLY -j RETURN"
	// An IPv6 reply first loses a tunnel's mark: with it the reply went back into the tunnel, as only the
	// private destinations are looked up in the main table and a LAN's delegated prefix is public.
	unmark6 := "-m conntrack --ctdir REPLY -m mark ! --mark 0x00ff0000/0x00ff0000 -j MARK --set-xmark 0x00000000/0x00ff0000"
	if n := strings.Count(mangleRestoreRules(script), unmark6); n != 1 || strings.Contains(script, "\niptables -t mangle -A WR_PREROUTING "+unmark6) {
		t.Fatalf("the mark is taken from %d families' replies, want IPv6 alone:\n%s", n, script)
	}
	wan := "-i ppp0 -j RETURN"
	rules := strings.Split(strings.TrimSpace(mangleRestoreRules(script)), "\n")
	blocks := 0
	for i, r := range rules {
		if !strings.HasSuffix(r, restore) {
			continue
		}
		blocks++
		if blocks == 2 {
			if i+1 >= len(rules) || !strings.HasSuffix(rules[i+1], " "+unmark6) {
				t.Fatalf("IPv6: want the replies' mark taken after the restore:\n%s", strings.Join(rules, "\n"))
			}
			i++
		}
		if i+3 >= len(rules) || !strings.HasSuffix(rules[i+1], " "+reply) || !strings.HasSuffix(rules[i+2], " "+wan) ||
			!strings.Contains(rules[i+3], "--match-set wr_list_") {
			t.Fatalf("want restore, reply return, WAN return, zones:\n%s", strings.Join(rules, "\n"))
		}
	}
	if blocks != 2 {
		t.Fatalf("restore blocks = %d, want one per family:\n%s", blocks, strings.Join(rules, "\n"))
	}
	for _, ipt := range []string{"iptables", "ip6tables"} {
		for _, ch := range []string{"WR_PREROUTING", "WR_PREROUTING_S"} {
			want := ipt + " -t mangle -A " + ch + " " + restore + "\n"
			if ipt == "ip6tables" {
				want += ipt + " -t mangle -A " + ch + " " + unmark6 + "\n"
			}
			want += ipt + " -t mangle -A " + ch + " " + reply + "\n" +
				ipt + " -t mangle -A " + ch + " " + wan + "\n"
			if !strings.Contains(script, want) {
				t.Fatalf("fallback of %s %s lacks the guard after the restore:\n%s", ipt, ch, script)
			}
		}
	}
	teardown := pl.RenderTeardownScript(Options{}, io)
	for _, want := range []string{"iptables -t mangle -F WR_PREROUTING 2>/dev/null || true", "iptables -t mangle -X WR_PREROUTING 2>/dev/null || true"} {
		if !strings.Contains(teardown, want) {
			t.Fatalf("teardown lacks %q:\n%s", want, teardown)
		}
	}
	// No addrtype match: KeeneticOS does not load xt_addrtype and a refused rule fails the commit.
	if strings.Contains(script, "addrtype") {
		t.Fatalf("the plane must not use xt_addrtype:\n%s", script)
	}
}

// What the guard changes, packet by packet: a LAN flow is marked and saved as before, and a reply of a
// flow WayHop marked keeps its restored mark; an unmarked flow's reply and every packet the WAN side
// opens stay unmarked and save nothing.
func TestIptablesInboundGuardBehaviour(t *testing.T) {
	pl, _, err := Compile(inboundGuardProfile(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	tunnel := markFor(t, pl, "list_all")
	rules := mangleRestoreRules(pl.RenderIptablesScript(IpsetOptions{WanIface: "ppp0"}))
	all := map[string]bool{"wr_list_all_4": true}
	cases := []struct {
		name         string
		pkt          chainPacket
		mark, ctmark uint32
	}{
		{"LAN flow, first packet", chainPacket{iif: "br0"}, tunnel, tunnel},
		{"LAN flow, its reply", chainPacket{iif: "nwg5", reply: true, ctmark: tunnel, ctstate: "ESTABLISHED"}, tunnel, tunnel},
		{"port forward, inbound packet", chainPacket{iif: "ppp0"}, 0, 0},
		{"port forward, later inbound packet", chainPacket{iif: "ppp0", ctstate: "ESTABLISHED"}, 0, 0},
		{"port forward, LAN server's reply", chainPacket{iif: "br0", reply: true, ctstate: "ESTABLISHED"}, 0, 0},
	}
	for _, c := range cases {
		mark, ctmark := chainRun(t, rules, all, c.pkt)
		if mark != c.mark || ctmark != c.ctmark {
			t.Errorf("%s: mark %#x ctmark %#x, want %#x %#x", c.name, mark, ctmark, c.mark, c.ctmark)
		}
	}

	// Without a usable WAN interface name only the reply guard is rendered.
	bad := mangleRestoreRules(pl.RenderIptablesScript(IpsetOptions{WanIface: "bad name"}))
	if strings.Contains(bad, " -i ") || !strings.Contains(bad, "-m conntrack --ctdir REPLY -j RETURN") {
		t.Fatalf("invalid WAN name: want the reply guard alone:\n%s", bad)
	}
}

// A reply of a flow routed into a KeeneticOS access policy still leaves with the policy's whole mark:
// the slot rewrite the bottom of the chain gave it is done ahead of the reply return.
func TestIptablesInboundGuardKeepsThePolicyRewriteOnReplies(t *testing.T) {
	plan, _, err := Compile(ndmPolicyProfile(), Options{NDMPolicies: ndmPolicyMarks})
	if err != nil {
		t.Fatal(err)
	}
	policyZone, _ := policyAndTunnelZones(t, plan)
	rules := mangleRestoreRules(plan.RenderIptablesScript(IpsetOptions{}))
	slot := policyZone.Mark
	mark, ctmark := chainRun(t, rules, map[string]bool{"wr_list_via_policy_4": true},
		chainPacket{iif: "nwg0", reply: true, ctmark: slot, ctstate: "ESTABLISHED"})
	if mark != policyZone.NDMMark || ctmark != slot {
		t.Fatalf("policy reply: mark %#x ctmark %#x, want %#x %#x:\n%s", mark, ctmark, policyZone.NDMMark, slot, rules)
	}
	// An unrestored reply whose remote side is in the policy's list is not marked at all.
	if mark, ctmark := chainRun(t, rules, map[string]bool{"wr_list_via_policy_4": true},
		chainPacket{iif: "br0", reply: true, ctstate: "ESTABLISHED"}); mark != 0 || ctmark != 0 {
		t.Fatalf("inbound flow's reply: mark %#x ctmark %#x, want none", mark, ctmark)
	}
}
