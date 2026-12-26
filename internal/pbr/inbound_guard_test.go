package pbr

import (
	"slices"
	"strings"
	"testing"
)

// inboundPlan carries a destination list, an "everyone except" source-only zone and a tunnel peer:
// every way a packet of an inbound flow (a port forward, a peer reaching a LAN server) could be
// marked into the tunnel.
func inboundPlan() *Plan {
	return &Plan{Table: "wayhop_pbr", Mask: 0x00ff0000,
		BypassV4: []string{"198.51.100.20/32"},
		Egresses: []Egress{{Tag: "direct", Kind: EgressWAN, Mark: 0x10000, Table: 254},
			{Tag: "wg1", Kind: EgressInterface, Iface: "wr_wg1", Mark: 0x20000, Table: 151}},
		Zones: []Zone{
			{Name: "list_media", EgressTag: "wg1", Mark: 0x20000, V4: []string{"203.0.113.0/24"}},
			{Name: "src_kids", EgressTag: "wg1", Mark: 0x20000, SrcScoped: true, SrcNegate: true, SrcV4: []string{"192.168.1.50/32"}},
		},
	}
}

// chainBody returns the lines of one chain of an nft program.
func chainBody(t *testing.T, nft, name string) []string {
	t.Helper()
	i := strings.Index(nft, "\tchain "+name+" {\n")
	if i < 0 {
		t.Fatalf("no chain %s:\n%s", name, nft)
	}
	body := nft[i:]
	body = body[:strings.Index(body, "\n\t}\n")]
	var out []string
	for _, l := range strings.Split(body, "\n")[1:] {
		out = append(out, strings.TrimSpace(l))
	}
	return out
}

func linePrefixIndex(lines []string, prefix string) int {
	for i, l := range lines {
		if strings.HasPrefix(l, prefix) {
			return i
		}
	}
	return -1
}

// TestInboundGuard_WrMark: in both marking chains the guard comes after every connmark restore (a flow
// WayHop marked keeps its mark in both directions) and before the first zone line (nothing else is
// classified for a reply or for a flow addressed to the router, a port forward before its DNAT).
func TestInboundGuard_WrMark(t *testing.T) {
	nft := inboundPlan().RenderNft()
	const reply = "ct direction reply return"
	const local = "ct state new fib daddr type local meta mark set meta mark & 0xff00ffff | 0x00010000 ct mark set ct mark & 0xff00ffff | 0x00010000 accept"
	for _, chain := range []string{"wr_mark", "wr_mark_late"} {
		lines := chainBody(t, nft, chain)
		r, l := linePrefixIndex(lines, reply), linePrefixIndex(lines, local)
		if r < 0 || l != r+1 {
			t.Fatalf("%s: guard missing or split (reply %d, local %d):\n%s", chain, r, l, strings.Join(lines, "\n"))
		}
		for _, restore := range []string{
			"ct mark & 0x00ff0000 == 0x00010000 meta mark set meta mark & 0xff00ffff | 0x00010000 accept",
			"ct mark & 0x00ff0000 == 0x00020000 meta mark set meta mark & 0xff00ffff | 0x00020000 accept",
		} {
			if i := linePrefixIndex(lines, restore); i < 0 || i > r {
				t.Errorf("%s: restore %q at %d, must precede the guard at %d", chain, restore, i, r)
			}
		}
		for _, zone := range []string{"ip daddr @list_media_4 ", "ip saddr != @src_kids_s4 "} {
			if i := linePrefixIndex(lines, zone); i < 0 || i < l {
				t.Errorf("%s: zone line %q at %d, must follow the guard at %d", chain, zone, i, l)
			}
		}
		// The peer bypass stays first: its accept never reaches the guard.
		if linePrefixIndex(lines, "ip daddr @bypass4 ") > r {
			t.Errorf("%s: bypass accept moved after the guard", chain)
		}
		// The connmark save is still the chain's end.
		if s := linePrefixIndex(lines, "meta mark & 0x00ff0000 == 0x00020000 ct mark set"); s < l {
			t.Errorf("%s: save at %d before the guard", chain, s)
		}
	}
}

// TestInboundGuard_NothingToClassify: a plan that marks nothing but its peers renders as before.
func TestInboundGuard_NothingToClassify(t *testing.T) {
	pl := inboundPlan()
	pl.Zones = nil
	if nft := pl.RenderNft(); strings.Contains(nft, "ct direction") || strings.Contains(nft, "fib daddr") {
		t.Errorf("a plan without zones got the inbound guard:\n%s", nft)
	}
}

// TestInboundGuard_NoWANMark: without a WAN mark to pin, a packet to the router is only left alone.
func TestInboundGuard_NoWANMark(t *testing.T) {
	pl := inboundPlan()
	pl.Egresses = pl.Egresses[1:]
	lines := chainBody(t, pl.RenderNft(), "wr_mark")
	r := linePrefixIndex(lines, "ct direction reply return")
	if r < 0 || lines[r+1] != "fib daddr type local return" {
		t.Errorf("guard without a WAN mark:\n%s", strings.Join(lines, "\n"))
	}
}

// TestInboundGuard_DNSTable: the names' chains never mark a reply (a listed peer reaching a LAN server).
func TestInboundGuard_DNSTable(t *testing.T) {
	plan, _, err := Compile(fastProfile(), fastOptions())
	if err != nil {
		t.Fatal(err)
	}
	nft := plan.RenderNft()
	dns := nft[strings.Index(nft, "table inet wayhop_dns {}\n"):]
	for chain, first := range map[string]int{"wd_mark": 0, "wd_mark_late": 1} {
		lines := chainBody(t, dns, chain)
		if len(lines) <= first+1 || lines[first+1] != "ct direction reply return" {
			t.Errorf("%s: the reply guard is not ahead of every marking line:\n%s", chain, strings.Join(lines, "\n"))
		}
	}
	// The plan's own chains carry the guard too, and keep it after the restore.
	lines := chainBody(t, nft, "wr_mark")
	if r := linePrefixIndex(lines, "ct direction reply return"); r < 0 || linePrefixIndex(lines, "ct mark & 0x00ff0000 == ") > r {
		t.Errorf("wr_mark of the fast plan:\n%s", strings.Join(lines, "\n"))
	}
}

// TestIPv6ReplyKeepsNoTunnelMark: a reply that got the tunnel's mark back was routed by the tunnel's
// table, as the LAN client's address is a public one: it went back into the tunnel, and IPv6 of the
// tunnelled lists did not work on a LAN with a delegated prefix. The WAN mark (a port forward's) stays.
func TestIPv6ReplyKeepsNoTunnelMark(t *testing.T) {
	const line = "meta nfproto ipv6 ct direction reply ct mark & 0x00ff0000 != 0x00010000 return"
	p := nftListProfile()
	if plan := compileGuard(t, p); strings.Contains(plan.RenderNft(), line) {
		t.Fatal("a plan without IPv6 has the IPv6 rule")
	}
	p.RoutingLists[0].Manual = append(p.RoutingLists[0].Manual, "2001:db8:5::/48")
	nft := compileGuard(t, p).RenderNft()
	for _, chain := range []string{"wr_mark", "wr_mark_late"} {
		lines := chainBody(t, nft, chain)
		at, restore := linePrefixIndex(lines, line), linePrefixIndex(lines, "ct mark & 0x00ff0000 == ")
		if at < 0 || restore < at {
			t.Errorf("%s: the replies' rule is at %d, the restore at %d:\n%s", chain, at, restore, strings.Join(lines, "\n"))
		}
	}
}

// TestReplyLosesTheTunnelMarkLast: the last chain before routing takes a tunnel's mark off a reply to any
// address the ip rules do not look up in the main table, whoever put it there.
func TestReplyLosesTheTunnelMarkLast(t *testing.T) {
	nft := compileGuard(t, nftListProfile()).RenderNft()
	want := []string{
		"type filter hook prerouting priority dstnat + 10; policy accept;",
		"ct direction original return",
		"ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } return",
		"meta mark & 0x00ff0000 == { 0x00020000, 0x00030000 } meta mark set meta mark & 0xff00ffff",
	}
	if got := chainBody(t, nft, "wr_reply"); !slices.Equal(got, want) {
		t.Errorf("wr_reply:\n%s", strings.Join(got, "\n"))
	}
	plan, _, err := Compile(fastProfile(), fastOptions())
	if err != nil {
		t.Fatal(err)
	}
	if got := chainBody(t, plan.RenderNft(), "wr_reply"); len(got) != len(want) {
		t.Errorf("wr_reply of the fast plan:\n%s", strings.Join(got, "\n"))
	}
}

// TestSlotOfTailscaleIsLeftFree: the seventh exit does not get the mark tailscaled puts on its own
// packets, unless the applied plan has it there already or nothing else is left.
func TestSlotOfTailscaleIsLeftFree(t *testing.T) {
	tags := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	if got := assignSlots(tags, nil, 253); got["f"] != 5 || got["g"] != 7 || got["h"] != 8 {
		t.Errorf("fresh: %v", got)
	}
	if got := assignSlots(tags, map[string]int{"h": tailscaleSlot}, 253); got["h"] != tailscaleSlot || got["g"] != 7 {
		t.Errorf("stored: %v", got)
	}
	seen := map[int]bool{}
	for tag, slot := range assignSlots(tags, nil, 7) {
		if seen[slot] || slot > 7 {
			t.Errorf("full: %s got slot %d", tag, slot)
		}
		seen[slot] = true
	}
}
