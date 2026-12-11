package pbr

import (
	"fmt"
	"strings"
)

// FakeIP on the KeeneticOS ipset plane: the static half lives in the authenticated program (this
// file), the mappings in two data files the daemon keeps under IpsetOptions.FakeIPState.
//
//   - filter FORWARD: LAN traffic to a FakeIP address that is still synthetic is refused. A mapped
//     flow is DNAT'd in nat PREROUTING before filter sees it, so only an unmapped or unmarked one is
//     left, and it never reaches the provider.
//   - nat PREROUTING: LAN traffic to the FakeIP range goes through FakeIPChain, whose rules DNAT each
//     address to its real one only when the packet carries its zone's mark (set in mangle, which runs
//     first). A flow the plane did not mark is not rewritten and meets the refusal above.
//   - <state>.nat (iptables-restore input for FakeIPChain) and <state>.ipset (ipset restore input):
//     data, not shell, restored after a firewall rebuild.

// FakeIPPrefix is the range FakeIP addresses are handed out from (RFC 2544 benchmarking range).
const FakeIPPrefix = "198.18.0.0/15"

// FakeIPChain is the nat chain holding the per-address DNAT rules.
const FakeIPChain = "WH_FAKEIP"

// FakeIPOn reports whether the program carries the FakeIP plane: a FakeIP zone, the resolver to send
// its names to, and a state path.
func (pl *Plan) FakeIPOn(io IpsetOptions) bool {
	// The resolver-fed sets (DynamicDomainSets, fast mode) are what the FakeIP addresses go into.
	return io.DynamicDomainSets && io.FakeIPDNS != "" && io.FakeIPState != "" && validStampPath.MatchString(io.FakeIPState) &&
		pl.HasFakeIPZone()
}

// The rules below name no interface: a segment that comes up after the Apply (a guest bridge, a VPN
// server's clients) gets FakeIP answers from dnsmasq too and must be covered the same way. Nothing
// but a FakeIP answer leads to this range, and the DNAT rules also need a list's mark.

// fakeIPRefusal refuses a flow still addressed to the FakeIP range after the nat table: it has no mapping.
func fakeIPRefusal() string {
	return fmt.Sprintf("FORWARD -d %s -j REJECT --reject-with icmp-port-unreachable", FakeIPPrefix)
}

// fakeIPGapDrop refuses a mapped flow whose packet lost its list's mark. NDM rebuilds the mangle table
// (an interface going down does it): until the hook marks again, an established FakeIP flow keeps its
// DNAT but routes by the main table, to the WAN, and the kill switch's backstop does not know the real
// address (its set holds the fake). Original direction only: replies carry no mark of their own here.
// The mark is written as iptables prints it.
func fakeIPGapDrop(mask uint32) string {
	return fmt.Sprintf("FORWARD -m conntrack --ctstate DNAT --ctorigdst %s --ctdir ORIGINAL -m mark --mark 0x0/0x%x -j DROP", FakeIPPrefix, mask)
}

// fakeIPJump enters the DNAT chain from the LAN's bridges only (KeeneticOS segments are bridges, so one
// created later is covered by the wildcard). Every other interface - an uplink, a second ISP or LTE
// link, PPPoE, a tunnel - never reaches it: a mapped fake address is in its list's set and gets marked
// from any interface, so an open jump let anyone outside send to it and be relayed by the router to the
// real address and into the list's tunnel (OPUS-D28, OPUS-D29). Such a packet meets the FORWARD REJECT.
// A VPN server's clients are refused the same way: refused, never leaked.
func fakeIPJump() string {
	return fmt.Sprintf("PREROUTING -i br+ -d %s -j %s", FakeIPPrefix, FakeIPChain)
}

// fakeIPJumpUnscoped is the jump earlier builds of this branch installed (no interface): removed by every
// program and teardown so an upgraded router does not keep it beside the scoped one.
func fakeIPJumpUnscoped() string {
	return fmt.Sprintf("PREROUTING -d %s -j %s", FakeIPPrefix, FakeIPChain)
}

// fakeIPOutsideReturns are the RETURNs an earlier build of this branch put ahead of an unscoped jump
// (WAN and tunnel devices only: a second uplink was not fenced, OPUS-D29). The jump now admits the LAN's
// bridges alone; these are named only to be removed from a router that has them.
func (pl *Plan) fakeIPOutsideReturns(io IpsetOptions) []string {
	devs := sortedUnique(append([]string{io.WanIface}, pl.tunnelDevices()...))
	var out []string
	for _, d := range devs {
		if d != "" {
			out = append(out, fmt.Sprintf("PREROUTING -i %s -d %s -j RETURN", d, FakeIPPrefix))
		}
	}
	return out
}

// FakeIPNatFile and FakeIPSetFile are the data files under a state path.
func FakeIPNatFile(state string) string { return state + ".nat" }
func FakeIPSetFile(state string) string { return state + ".ipset" }

// renderFakeIPFilter writes the refusals (filter section: a filter rebuild re-runs it).
func (pl *Plan) renderFakeIPFilter(b *strings.Builder, io IpsetOptions) {
	if !pl.FakeIPOn(io) {
		return
	}
	b.WriteString("# FakeIP: a LAN flow still addressed to the FakeIP range has no mapping; refuse it.\n")
	for _, r := range []string{fakeIPRefusal(), fakeIPGapDrop(pl.Mask)} {
		fmt.Fprintf(b, "iptables -C %s 2>/dev/null || iptables -I %s\n", r, r)
	}
}

// renderFakeIPNat writes the chain, its jumps and the restore of the daemon's mappings. It runs after
// the mangle chain, so the marks the DNAT rules match on are in place first.
func (pl *Plan) renderFakeIPNat(b *strings.Builder, io IpsetOptions) {
	if !pl.FakeIPOn(io) {
		return
	}
	b.WriteString("# FakeIP: the DNAT chain, its jumps, and the daemon's mappings (data files).\n")
	fmt.Fprintf(b, "iptables -t nat -N %s 2>/dev/null || true\n", FakeIPChain)
	j := fakeIPJump()
	fmt.Fprintf(b, "iptables -t nat -C %s 2>/dev/null || iptables -t nat -I %s\n", j, j)
	// What earlier builds installed: the unscoped jump and the RETURNs that tried to fence it.
	fmt.Fprintf(b, "while iptables -t nat -D %s 2>/dev/null; do :; done\n", fakeIPJumpUnscoped())
	for _, r := range pl.fakeIPOutsideReturns(io) {
		fmt.Fprintf(b, "while iptables -t nat -D %s 2>/dev/null; do :; done\n", r)
	}
	// if/fi, not &&: a missing file (no mapping yet) must not become the program's exit status, which
	// Apply reads as the plane failing; a restore that fails still does.
	nat, set := FakeIPNatFile(io.FakeIPState), FakeIPSetFile(io.FakeIPState)
	fmt.Fprintf(b, "if [ -r %s ]; then iptables_restore --noflush < %s; fi\n", nat, nat)
	fmt.Fprintf(b, "if [ -r %s ]; then ipset restore -! < %s; fi\n", set, set)
}

// renderFakeIPTeardown removes what the two writers above installed.
func (pl *Plan) renderFakeIPTeardown(b *strings.Builder, io IpsetOptions) {
	if io.FakeIPDNS == "" {
		return
	}
	fmt.Fprintf(b, "while iptables -t nat -D %s 2>/dev/null; do :; done\n", fakeIPJump())
	fmt.Fprintf(b, "while iptables -t nat -D %s 2>/dev/null; do :; done\n", fakeIPJumpUnscoped())
	for _, r := range pl.fakeIPOutsideReturns(io) {
		fmt.Fprintf(b, "while iptables -t nat -D %s 2>/dev/null; do :; done\n", r)
	}
	fmt.Fprintf(b, "while iptables -D %s 2>/dev/null; do :; done\n", fakeIPRefusal())
	fmt.Fprintf(b, "while iptables -D %s 2>/dev/null; do :; done\n", fakeIPGapDrop(pl.Mask))
	fmt.Fprintf(b, "iptables -t nat -F %s 2>/dev/null || true\n", FakeIPChain)
	fmt.Fprintf(b, "iptables -t nat -X %s 2>/dev/null || true\n", FakeIPChain)
}

// FakeIPZoneMark returns the mark a FakeIP zone's traffic carries and the plan's mask, as the DNAT
// rules match them ("0x00020000", "0x00ff0000").
func (pl *Plan) FakeIPZoneMark(zone string) (mark, mask string, ok bool) {
	for _, z := range pl.Zones {
		if z.Name == zone && z.FakeIP {
			return hexMark(z.Mark), hexMark(pl.Mask), true
		}
	}
	return "", "", false
}
