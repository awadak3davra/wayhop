package pbr

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"wayhop/internal/model"
)

// hexMark formats a 32-bit fwmark/mask.
func hexMark(v uint32) string { return fmt.Sprintf("0x%08x", v) }

// markSet renders the nft expression that sets our mark bits while preserving any
// non-owned bits (so it coexists with fw4's own marks).
func (pl *Plan) markSet(mark uint32) string {
	return fmt.Sprintf("meta mark set meta mark & %s | %s", hexMark(^pl.Mask), hexMark(mark))
}

// connmarkRestoreLines renders the L2 restore-first rules for the TOP of wr_mark: for each egress
// mark, if an established connection's saved connmark (set by `ct mark set meta mark` at the chain's
// end) carries that egress's owned bits, re-adopt it and `accept`. So a long-lived flow keeps its
// chosen exit even after its destination later leaves an (e.g. DNS-populated, expiring) set, instead
// of falling to the WAN default mid-connection — a censored-traffic leak / dropped call. This is the
// nft mirror of the ipset/iptables plane's `CONNMARK --restore-mark --nfmask M --ctmask M`
// (render_ipset.go). nft CANNOT express a single masked meta↔ct merge — real `nft -f` rejects
// `meta mark set meta mark & ~M | ct mark & M` with "Right hand side of binary operation (|) must be
// constant". So instead the chain compares `ct mark` to each egress's
// CONSTANT mark and re-apply that constant via the proven markSet form — valid nft AND it preserves
// non-owned (fw4) bits. Terminating (`accept`): a pinned flow short-circuits the per-zone
// re-classification below, which is precisely the egress affinity L2 exists to provide. Marks are
// de-duped; a 0 mark (no egress chosen) is skipped so unpinned flows fall through to normal matching.
func (pl *Plan) connmarkRestoreLines() []string {
	var out []string
	seen := map[uint32]bool{}
	for _, e := range pl.Egresses {
		if e.Mark == 0 || seen[e.Mark] {
			continue
		}
		seen[e.Mark] = true
		out = append(out, fmt.Sprintf("ct mark & %s == %s %s accept",
			hexMark(pl.Mask), hexMark(e.Mark), pl.markSet(e.Mark)))
	}
	return out
}

// connmarkSaveLines renders the MASKED connmark save for the bottom of wr_mark: for each distinct
// egress mark, when the packet carries that egress's owned meta-mark bits, write ONLY those bits into
// the connmark, preserving any NON-owned bits a coexisting subsystem (e.g. mwan3's per-connection WAN
// selection) keeps there. This replaces a bare `ct mark set meta mark` — a full 32-bit copy that
// clobbered out-of-mask connmark bits — with the masked equivalent of the ipset/iptables plane's
// `CONNMARK --save-mark --nfmask M --ctmask M`, honoring the package's only-touch-bits-inside-Mask
// principle on BOTH planes. Constant-RHS form (`ct mark set ct mark & ~M | <const>`) so real `nft -f`
// accepts it, exactly like markSet / connmarkRestoreLines. Marks are de-duped; the 0 mark is skipped.
func (pl *Plan) connmarkSaveLines() []string {
	var out []string
	seen := map[uint32]bool{}
	for _, e := range pl.Egresses {
		if e.Mark == 0 || seen[e.Mark] {
			continue
		}
		seen[e.Mark] = true
		out = append(out, fmt.Sprintf("meta mark & %s == %s ct mark set ct mark & %s | %s",
			hexMark(pl.Mask), hexMark(e.Mark), hexMark(^pl.Mask), hexMark(e.Mark)))
	}
	return out
}

// inboundGuardLines keep the classification of wr_mark/wr_mark_late to the original direction of
// flows that start at the LAN. They sit after the L2 restore and before the first zone line, so a flow
// WayHop marked keeps its restored mark in both directions exactly as before.
//
//   - A reply-direction packet the restore did not take belongs to a flow WayHop never marked: one that
//     came in from outside (a port forward, a peer reaching a LAN server). Its destination is that
//     remote peer, and a zone naming the peer (or a device-scoped list naming the LAN server as its
//     source) used to mark it into a tunnel: the reply left by the tunnel with the wrong source and the
//     save below pinned the whole flow there. It is left unmarked and routes by the main table.
//   - The first packet of a flow addressed to the router itself is pinned to the WAN mark in the
//     connmark, as a bypass is. A port forward is addressed to the router here, ahead of its DNAT
//     (mangle runs before dstnat), so a 0.0.0.0/0 list or an "everyone except" source zone no longer
//     marks it and saves a tunnel into its connmark; every later packet, both directions and the
//     post-DNAT pass of wr_mark_late included, takes the WAN mark from the restore. Routing to a local
//     address is unchanged (the local table comes first). `ct state new` keeps the fib lookup to one
//     per flow.
//
// A plan without a WAN egress mark (none Compile builds) only returns for such packets.
func (pl *Plan) inboundGuardLines() []string {
	out := []string{"ct direction reply return"}
	wan := pl.markByKind(EgressWAN)
	if wan == 0 {
		return append(out, "fib daddr type local return")
	}
	return append(out, fmt.Sprintf("ct state new fib daddr type local %s ct mark set ct mark & %s | %s accept",
		pl.markSet(wan), hexMark(^pl.Mask), hexMark(wan)))
}

func nftElements(cidrs []string) string { return strings.Join(cidrs, ", ") }

// nftStrSet renders an anonymous nft set of quoted strings (iface names). nft accepts trailing-*
// wildcards inside an iifname set (validated on-device), so SrcIface entries pass through verbatim.
func nftStrSet(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = `"` + s + `"`
	}
	return "{ " + strings.Join(q, ", ") + " }"
}

// nftRawSet renders an anonymous nft set of raw tokens (MAC addresses).
func nftRawSet(ss []string) string { return "{ " + strings.Join(ss, ", ") + " }" }

// nftIntSet renders an anonymous nft set of integers (ports).
func nftIntSet(ns []int) string {
	q := make([]string, len(ns))
	for i, n := range ns {
		q[i] = strconv.Itoa(n)
	}
	return "{ " + strings.Join(q, ", ") + " }"
}

// srcMatchPrefix renders the family-agnostic nft source-match terms (iface, mac, port) for a
// source-scoped zone, in a stable order, each as an anonymous set. Returns "" when the zone has
// none. The caller appends the family-specific `ip/ip6 saddr @<name>_s4/_s6` term after this.
func (z *Zone) srcMatchPrefix() string {
	var parts []string
	op := " " // positive match; " != " inverts every source term for an "except" (negated) zone
	if z.SrcNegate {
		op = " != "
	}
	if len(z.SrcIface) > 0 {
		parts = append(parts, "iifname"+op+nftStrSet(z.SrcIface))
	}
	if len(z.SrcMAC) > 0 {
		parts = append(parts, "ether saddr"+op+nftRawSet(z.SrcMAC))
	}
	if len(z.SrcPort) > 0 {
		// th sport needs a transport header — guard with l4proto so non-tcp/udp packets skip it.
		parts = append(parts, "meta l4proto { tcp, udp } th sport"+op+nftIntSet(z.SrcPort))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " ") + " "
}

// RenderNft returns the full nftables ruleset for this plan's OWN table (applied via
// `nft -f -`). It only ever touches `table inet <pl.Table>`, so it coexists with fw4
// and sing-box's auto_redirect table and survives `fw4 reload` (re-apply on reload).
func (pl *Plan) RenderNft() string {
	var b strings.Builder
	// Self-flushing idiom: one atomic `nft -f` transaction that recreates our table from
	// scratch (ensure-exists → delete → recreate) so apply is idempotent with no gap.
	fmt.Fprintf(&b, "table inet %s {}\ndelete table inet %s\n", pl.Table, pl.Table)
	fmt.Fprintf(&b, "table inet %s {\n", pl.Table)

	// Phase 1b flow-offload (flowtable + the mark-gated flow-add chain) is deliberately NOT
	// emitted in this core transaction: it loads separately in RenderOffload, run by Apply as a
	// best-effort second `nft -f -` AFTER this plane succeeds. A kernel without CONFIG_NF_FLOW_TABLE
	// (flowtable rejected) or a NIC that can't do `flags offload` (hw rejected) would otherwise fail
	// this single atomic transaction and tear down the ENTIRE routing plane (every carve-out + the
	// kill-switch blackhole). Splitting it out means such a box degrades offload only, never routing.

	if len(pl.BypassV4) > 0 {
		fmt.Fprintf(&b, "\tset bypass4 { type ipv4_addr; flags interval; elements = { %s } }\n", nftElements(pl.BypassV4))
	}
	if len(pl.BypassV6) > 0 {
		fmt.Fprintf(&b, "\tset bypass6 { type ipv6_addr; flags interval; elements = { %s } }\n", nftElements(pl.BypassV6))
	}
	for _, z := range pl.Zones {
		if len(z.V4) > 0 {
			fmt.Fprintf(&b, "\tset %s_4 { type ipv4_addr; flags interval; elements = { %s } }\n", z.Name, nftElements(z.V4))
		}
		if len(z.V6) > 0 {
			fmt.Fprintf(&b, "\tset %s_6 { type ipv6_addr; flags interval; elements = { %s } }\n", z.Name, nftElements(z.V6))
		}
		// Source-scoped zones (Phase C): a separate saddr set per family so the wr_mark line
		// can match `ip saddr @<name>_s4` in addition to its dest set.
		if len(z.SrcV4) > 0 {
			fmt.Fprintf(&b, "\tset %s_s4 { type ipv4_addr; flags interval; elements = { %s } }\n", z.Name, nftElements(z.SrcV4))
		}
		if len(z.SrcV6) > 0 {
			fmt.Fprintf(&b, "\tset %s_s6 { type ipv6_addr; flags interval; elements = { %s } }\n", z.Name, nftElements(z.SrcV6))
		}
	}
	// The fast DNS plane's sets (fastdns.go): the resolver-fed dlist sets and the core-only lists'
	// static sets. None on a plan without names or core-only lists.
	b.WriteString(pl.fastSetDecls())

	// The classification rules below are rendered ONCE into mb and emitted by BOTH prerouting
	// chains (wr_mark and wr_mark_late) — see the wr_mark_late comment after them for why this
	// plane needs two passes over the same rules.
	var mb strings.Builder
	// Anti-loop bypass FIRST + TERMINATING (#12/#13): tunnel peer/server IPs must egress via WAN and
	// STOP here — `accept` short-circuits both the L2 restore and the per-zone match below. Without the
	// accept (and with the bypass below the restore, as before), a peer IP that happens to fall inside a
	// routed CIDR (a broad geo/ASN list, or a /16 carve-out) got marked into the tunnel = the classic
	// routing loop, and an established peer flow whose connmark carried a tunnel mark was re-pinned by
	// the L2 restore. Bypass-first-terminating closes both, and mirrors the ipset plane's precedence.
	wanMark := pl.markByKind(EgressWAN)
	// Only a plan that CLASSIFIES something (a bypass or a zone line, not just the connmark
	// bookkeeping every plan carries) needs the second pass below.
	classified := len(pl.BypassV4) > 0 || len(pl.BypassV6) > 0
	if len(pl.BypassV4) > 0 {
		fmt.Fprintf(&mb, "\t\tip daddr @bypass4 %s accept\n", pl.markSet(wanMark))
	}
	if len(pl.BypassV6) > 0 {
		fmt.Fprintf(&mb, "\t\tip6 daddr @bypass6 %s accept\n", pl.markSet(wanMark))
	}
	// L2 restore-first connmark: re-adopt an established flow's previously-chosen egress (saved into
	// the connmark by `ct mark set meta mark` at the chain end) and accept, BEFORE re-classifying it
	// below — so a flow stays on its tunnel even after its dest leaves an expiring set. Peer IPs were
	// already accepted above, so the restore can't re-pin them. See connmarkRestoreLines for why this
	// is per-egress (nft can't express a masked meta↔ct merge).
	if pl.hasV6() {
		// An IPv6 reply gets no tunnel's mark back: it goes to the LAN client, whose address is a public
		// one of the delegated prefix, and the mark sent it into the tunnel it came from (the private
		// destinations alone are pinned to the main table). IPv4 keeps the mark: its clients are private,
		// and a strict reverse path check that honours marks needs it.
		fmt.Fprintf(&mb, "\t\tmeta nfproto ipv6 ct direction reply ct mark & %s != %s return\n", hexMark(pl.Mask), hexMark(wanMark))
	}
	for _, line := range pl.connmarkRestoreLines() {
		fmt.Fprintf(&mb, "\t\t%s\n", line)
	}
	// The classification lines go to zb first: the inbound guard (inboundGuardLines) is written
	// between the restore and them only when there is something to classify.
	mbHead := mb.Len()
	sourceOnly := false
	for _, z := range pl.Zones {
		// An access-policy zone is KeeneticOS's, which has no nftables; Compile only builds one from
		// policies read off NDM. Merging its whole mark through this plane's mask would route nothing.
		if z.NDMPolicy != "" {
			continue
		}
		// Source-scoped zones prepend source matches so ONLY traffic from the matching source
		// gets the mark (the dest set still bounds it to the rule's destinations — so this line
		// never matches a tunnel peer IP, which lives in @bypass and was marked WAN above; no
		// bypass re-assert is needed for source+dest zones). pre = the family-agnostic terms
		// (iface/mac/port); the per-family `ip/ip6 saddr @<name>_s4/_s6` is added after it.
		pre := z.srcMatchPrefix()
		// "" unless the plan has resolver-fed sets (fastdns.go dnsGuard): byte-identical otherwise.
		guard := pl.dnsGuard(z)
		// Cross-family guard: if the zone carries a source IP but NOT in this family (e.g. a v6
		// source on a v4 dest line), the source can't constrain this family's traffic — emitting
		// it would mark the dest for every source (an over-route). Skip that line. A zone with no
		// source IP (plain dest, or iface/mac/port only) is unaffected.
		neg := ""
		if z.SrcNegate {
			neg = "!= " // "except" zone: mark for every source NOT in the group's IP set
		}
		// Negated (except) zone: ALWAYS emit a family's dest line — the `!=` terms only carve out
		// exceptions, so a family whose exception lives in the OTHER family (e.g. a v6-only member on
		// a v4 dest, un-excludable on the v4 plane) still routes everyone in this family. Without the
		// SrcNegate escape the guard below would drop the line → the whole list silently routes nobody
		// on that family. Positive zones keep the original cross-family guard (a v6-only source on a v4
		// dest can't constrain v4, so skip it rather than over-route all v4).
		if len(z.V4) > 0 && (z.SrcNegate || len(z.SrcV4) > 0 || len(z.SrcV6) == 0) {
			src := ""
			if len(z.SrcV4) > 0 {
				src = fmt.Sprintf("ip saddr %s@%s_s4 ", neg, z.Name)
			}
			fmt.Fprintf(&mb, "\t\t%s%s%sip daddr @%s_4 %s\n", guard, pre, src, z.Name, pl.markSet(z.Mark))
			classified = true
		}
		if len(z.V6) > 0 && (z.SrcNegate || len(z.SrcV6) > 0 || len(z.SrcV4) == 0) {
			src := ""
			if len(z.SrcV6) > 0 {
				src = fmt.Sprintf("ip6 saddr %s@%s_s6 ", neg, z.Name)
			}
			fmt.Fprintf(&mb, "\t\t%s%s%sip6 daddr @%s_6 %s\n", guard, pre, src, z.Name, pl.markSet(z.Mark))
			classified = true
		}
		// The zone's remote prefixes (fast DNS plane, rlist sets filled from RAM) are marked as its
		// static set is, right after it. Its resolver-fed addresses (dlist) are marked in the separate
		// wayhop_dns table (RenderNftDNS) before this chain runs; every line here carries the guard
		// that keeps a stronger dlist mark (dnsGuard).
		if z.RemoteList != "" && !z.RemoteRouted && (z.SrcNegate || len(z.SrcV4) > 0 || len(z.SrcV6) == 0) {
			src := ""
			if len(z.SrcV4) > 0 {
				src = fmt.Sprintf("ip saddr %s@%s_s4 ", neg, z.Name)
			}
			fmt.Fprintf(&mb, "\t\t%s%s%sip daddr @%s %s\n", guard, pre, src, RlistSet(z.Name, 4), pl.markSet(z.Mark))
			classified = true
		}
		if z.RemoteList != "" && !z.RemoteRouted && !z.DNSNoV6 && (z.SrcNegate || len(z.SrcV6) > 0 || len(z.SrcV4) == 0) {
			src := ""
			if len(z.SrcV6) > 0 {
				src = fmt.Sprintf("ip6 saddr %s@%s_s6 ", neg, z.Name)
			}
			fmt.Fprintf(&mb, "\t\t%s%s%sip6 daddr @%s %s\n", guard, pre, src, RlistSet(z.Name, 6), pl.markSet(z.Mark))
			classified = true
		}
		// Source-only zone (no dest): matches EVERY destination from the matching source. Emit a
		// per-family saddr line when the source carries IPs; otherwise one family-agnostic line
		// (iface/mac/port). Never emit a condition-less line (pre=="" with no saddr would mark
		// everything) — a SrcScoped zone always has at least one matcher, but guard regardless.
		if len(z.V4) == 0 && len(z.V6) == 0 && !zoneHasDomains(z) && z.SrcScoped {
			wrote := false
			// neg belongs here for the same reason it belongs on the dest lines above: an
			// "except" zone marks every source NOT in the set. Without it a source-only zone
			// rendered the exact inverse of what the operator asked for - "route everyone
			// except the kids" routed ONLY the kids, and a blocking list blocked precisely the
			// devices meant to be left alone. The screen said one thing, the kernel did the other.
			if len(z.SrcV4) > 0 {
				fmt.Fprintf(&mb, "\t\t%s%sip saddr %s@%s_s4 %s\n", guard, pre, neg, z.Name, pl.markSet(z.Mark))
				wrote = true
			}
			if len(z.SrcV6) > 0 {
				fmt.Fprintf(&mb, "\t\t%s%sip6 saddr %s@%s_s6 %s\n", guard, pre, neg, z.Name, pl.markSet(z.Mark))
				wrote = true
			}
			if !wrote && pre != "" {
				fmt.Fprintf(&mb, "\t\t%s%s%s\n", guard, pre, pl.markSet(z.Mark))
				wrote = true
			}
			if wrote {
				sourceOnly = true
			}
		}
	}
	// Re-assert the anti-loop bypass AFTER any source-only line: such a line has no dest, so it
	// also matches a tunnel-peer IP — re-mark peer-destined traffic back to WAN (last matching
	// mark wins) so a tunnel's own packets to its peer never loop back into the tunnel.
	if sourceOnly {
		if len(pl.BypassV4) > 0 {
			fmt.Fprintf(&mb, "\t\tip daddr @bypass4 %s\n", pl.markSet(wanMark))
		}
		if len(pl.BypassV6) > 0 {
			fmt.Fprintf(&mb, "\t\tip6 daddr @bypass6 %s\n", pl.markSet(wanMark))
		}
	}
	if mb.Len() > mbHead {
		cls := mb.String()
		mb.Reset()
		mb.WriteString(cls[:mbHead])
		for _, l := range pl.inboundGuardLines() {
			fmt.Fprintf(&mb, "\t\t%s\n", l)
		}
		mb.WriteString(cls[mbHead:])
	}
	// Save the chosen egress fwmark into the connmark so the connection's exit is visible in
	// /proc/net/nf_conntrack (the Dashboard reads `mark=` to attribute each connection to its
	// tunnel/WAN). Informational only — it does not affect routing (the meta mark above does).
	// MASKED to Plan.Mask (per-egress constant form) so it preserves any non-owned connmark bits a
	// coexisting subsystem (mwan3) keeps there, matching the iptables plane's --ctmask.
	for _, l := range pl.connmarkSaveLines() {
		fmt.Fprintf(&mb, "\t\t%s\n", l)
	}
	if l := pl.scopedDirectSaveLine(); l != "" {
		fmt.Fprintf(&mb, "\t\t%s\n", l)
	}
	// Chain name must NOT be an nft reserved keyword — `chain mark { ... }` fails to
	// parse ("unexpected mark"), since `mark` is a keyword (meta mark / ct mark). Use a
	// namespaced identifier instead. (Caught only by a real `nft -f` on-device; the unit
	// tests use a mock runner and never parsed the ruleset.)
	b.WriteString("\tchain wr_mark {\n")
	b.WriteString("\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	b.WriteString(mb.String())
	b.WriteString("\t}\n")

	// Second pass at a LATER priority, for ICMP/UDP only. sing-box's own auto_redirect table
	// (`table inet sing-box`, which WayHop must not edit) ends its `prerouting_udp_icmp` chain —
	// `type filter hook prerouting priority dstnat + 2` (+ 3 since 1.14), i.e. AFTER our mangle-priority chain —
	// with `ct mark != <tun mark> meta mark set <exclude mark> ct mark set meta mark`. That is an
	// ABSOLUTE assignment, not a masked one, so it wipes the egress mark wr_mark just set and
	// poisons the connmark too (defeating the L2 restore above). The packet then finds no
	// `fwmark ... lookup <table>` ip rule, falls through to the main table and leaves via the WAN
	// — on OpenWrt, TCP to a routed CIDR would exit the tunnel while ICMP and UDP to the SAME
	// address exit the WAN, so a traceroute (and Telegram voice, and any UDP service on a routed
	// list) would silently bypass the tunnel. TCP escapes the clobber because that chain
	// returns on `meta l4proto != { icmp, udp, ipv6-icmp }` — hence the same guard here.
	//
	// Re-applying our marks after it is safe by construction: the engine's TUN excludes exactly
	// this plan's Zones ∪ Bypass (generator passes them as route_exclude_address, "single source of
	// truth"), so every destination these rules match is one the engine has already declined to
	// handle. The route lookup happens after the whole prerouting hook, so a mark set here still
	// steers the packet. What this cannot repair is UDP/ICMP egress affinity: the engine overwrites
	// the connmark on every packet before this chain runs, so the L2 restore can only re-adopt a
	// flow while its destination is still in the set.
	//
	// The priority leaves room behind the engine's: of two chains at one priority the kernel runs the one
	// registered last first, and at dstnat + 3 this pass tied with 1.14's chain. Whichever of the core and
	// the plane was loaded last then decided, and with the plane last UDP lost its tunnel.
	if classified || sourceOnly {
		b.WriteString("\tchain wr_mark_late {\n")
		// One step later when the plan has resolver-fed sets: their own late chain (wayhop_dns) runs at
		// lateMarkDNSPriority, and this one has to see its marks (fastdns.go RenderNftDNS).
		late := lateMarkDNSPriority
		if len(pl.DlistSets()) > 0 {
			late = lateMarkPriority
		}
		fmt.Fprintf(&b, "\t\ttype filter hook prerouting priority %s; policy accept;\n", late)
		b.WriteString("\t\tmeta l4proto != { icmp, udp, ipv6-icmp } return\n")
		b.WriteString(mb.String())
		b.WriteString("\t}\n")
	}

	b.WriteString(pl.unmarkReplies())
	b.WriteString(pl.keepScoped())
	b.WriteString(pl.keepOwnDNS())

	// The flow-offload chain (wr_offload) is emitted by RenderOffload (best-effort second
	// transaction), NOT here — see the flowtable note near the top of RenderNft.

	// TCP MSS clamping chain (QW1): SYN packets forwarded out any kernel tunnel egress have
	// their MSS option rewritten to `rt mtu` (the kernel's per-flow route MTU, updated by
	// ICMP frag-needed PMTU discovery). Without this, the AWG/WG encapsulation overhead
	// (~120 B typically → 1500-byte LAN frames become ~1380-byte tunnel frames) silently
	// fragments large TCP flows or causes PMTU blackholes — the primary cause of slow sites
	// and long TLS-handshake setup delays. `rt mtu` is dynamic, so it self-adjusts when the
	// path MTU changes (no hard-coded value). Only SYN packets carry the MSS option: at most
	// one match per TCP connection, negligible overhead. Chain lives in OUR self-flushing
	// table → RenderTeardown's `delete table` removes it atomically (fail-safe-safe).
	if ifaces := pl.mssIfaces(); len(ifaces) > 0 {
		b.WriteString("\tchain wr_mss {\n")
		b.WriteString("\t\ttype filter hook forward priority mangle; policy accept;\n")
		fmt.Fprintf(&b, "\t\toifname %s tcp flags & (fin|syn|rst|ack) == syn tcp option maxseg size set rt mtu\n", nftStrSet(ifaces))
		b.WriteString("\t}\n")
	}

	// Forwarded-LAN MASQUERADE on every tunnel egress dev. Forwarded LAN traffic steered out
	// an adopted/owned kernel tunnel iface (an EgressInterface egress) keeps its private
	// (RFC1918) source unless it is SNATed to the tunnel's source — the peer would otherwise have
	// no route back (the Keenetic iptables path MASQUERADEs every failover member the same way).
	// The match is on
	// oifname (the egress dev), NOT fwmark: by POSTROUTING the packet is already on the tunnel
	// dev, so masquerade is a harmless no-op for the router's own egress (already tunnel-src'd)
	// and only rewrites forwarded LAN flows. One line per UNIQUE iface so a failover re-election
	// to another member dev stays NATed. The chain lives in THIS plan's own self-flushing table,
	// so RenderTeardown's `delete table inet <pl.Table>` removes it automatically (fail-safe).
	// IPv6: a plan that marks IPv6 (hasV6: its fwmark rules and tunnel tables carry v6 too) also
	// masquerades v6 out of the tunnel devices. With a delegated prefix on the LAN and a dual-stack
	// tunnel, a marked v6 flow otherwise left the tunnel with the client's own public address: the
	// tunnel's peer saw it and had no route back. A tunnel with no v6 address drops such a packet
	// (masquerade finds no source), which is the fail-closed outcome. A v4-only plan renders as before.
	// WAN-fallback MASQUERADE companion to the tunnel-iface lines above. If a failover/
	// no-kill-switch policy ever routes WR-marked forwarded traffic OUT the WAN uplink dev (an
	// EgressWAN egress that carries a concrete Iface — e.g. a "direct" fallback that hands
	// general/failover flows to the WAN netdev instead of the main-table fall-through), those
	// forwarded LAN flows would leave un-NATed and the upstream would have no route back — the
	// same black-hole the tunnel masquerade prevents, mirroring render_ipset.go's WAN-fallback
	// SNAT (which MASQUERADEs WAN-marked forwarded traffic via Options.WanIface). Here the WAN
	// iface is read from the compiled Plan's EgressWAN.Iface (empty today → this stays a
	// byte-identical no-op for every current plan and protects the render/render_masq goldens).
	// Same posture as the tunnel lines: v4-only, oifname-matched (not fwmark), deduped against
	// the tunnel ifaces, and inside THIS plan's self-flushing table so RenderTeardown removes it.
	tunIfaces := pl.masqIfaces()
	wanIfaces := pl.masqWanIfaces(tunIfaces)
	if len(tunIfaces) > 0 || len(wanIfaces) > 0 {
		b.WriteString("\tchain wr_nat {\n")
		b.WriteString("\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
		for _, ifc := range tunIfaces {
			fmt.Fprintf(&b, "\t\tmeta nfproto ipv4 oifname \"%s\" masquerade\n", ifc)
		}
		if pl.hasV6() {
			for _, ifc := range tunIfaces {
				fmt.Fprintf(&b, "\t\tmeta nfproto ipv6 oifname \"%s\" masquerade\n", ifc)
			}
		}
		for _, ifc := range wanIfaces {
			fmt.Fprintf(&b, "\t\tmeta nfproto ipv4 oifname \"%s\" masquerade\n", ifc)
		}
		b.WriteString("\t}\n")
	}

	// The fast DNS plane's chains (fastdns.go): the core pin and the LAN DNS enforcement.
	b.WriteString(pl.fastChains())

	b.WriteString("}\n")
	// The resolver-fed sets and their marking chains, in a small table of their own (fastdns.go), in
	// the same transaction, so the two tables are replaced together.
	b.WriteString(pl.RenderNftDNS())
	return b.String()
}

// keepOwnDNS keeps the router's own questions to a resolver on the internet out of the core's redirect,
// which sent them to an address where nobody answers (generator/routerdns.go). The core's config names
// dnsmasq only; this covers a resolver under any other user. The binding to the address the packet
// already goes to is made before the redirect's chain, as in keepScoped: that one is at priority mangle
// (sing-box 1.13), and of two chains at one priority the kernel runs the one registered last first, so
// at the same number a core restarted under a running plane took the questions back. "" without a TUN.
func (pl *Plan) keepOwnDNS() string {
	if pl.CoreTun == "" {
		return ""
	}
	return "\tchain wr_dns_out {\n\t\ttype nat hook output priority mangle - 1; policy accept;\n" +
		"\t\toifname \"lo\" return\n\t\tmeta l4proto != { tcp, udp } return\n\t\tth dport != 53 return\n" +
		"\t\tmeta nfproto ipv4 dnat ip to ip daddr\n\t\tmeta nfproto ipv6 dnat ip6 to ip6 daddr\n\t}\n"
}

// unmarkReplies takes a tunnel's mark off a reply right before it is routed, unless it goes to a private
// IPv4 address, which the ip rules look up in the main table (privatePinRules). Any other client's
// reply went back into the tunnel it came from, and the connection never opened:
//   - a client outside the private ranges: the phone of a Tailscale exit node, a LAN on 100.64.0.0/10;
//   - every IPv6 client behind a Tailscale of 1.98 or later. wr_mark gives an IPv6 reply no mark, but
//     Tailscale restores the connection's own (mangle prerouting, the same 0xff0000 bits), before or
//     after wr_mark, whichever table was loaded last.
//
// The address is the client's own here: the reply's source NAT is undone at dstnat. "" when nothing goes to a tunnel.
func (pl *Plan) unmarkReplies() string {
	seen, marks := map[uint32]bool{}, []string(nil)
	for _, e := range pl.nonWanEgresses() {
		if e.Mark != 0 && !seen[e.Mark] {
			seen[e.Mark] = true
			marks = append(marks, hexMark(e.Mark))
		}
	}
	if len(marks) == 0 || len(pl.Zones) == 0 {
		return ""
	}
	return "\tchain wr_reply {\n\t\ttype filter hook prerouting priority " + replyUnmarkPriority + "; policy accept;\n" +
		"\t\tct direction original return\n" +
		"\t\tip daddr " + nftBraces(planePrivateV4) + " return\n" +
		fmt.Sprintf("\t\tmeta mark & %s == %s meta mark set meta mark & %s\n\t}\n", hexMark(pl.Mask), nftBraces(marks), hexMark(^pl.Mask))
}

func nftBraces(items []string) string { return "{ " + strings.Join(items, ", ") + " }" }

// keepScoped keeps the TCP of a device-scoped zone out of the core's redirect. The TUN cannot leave the
// zone's destinations out (every other device's traffic to them is the core's), so the redirect took the
// marked connection as well, and for a device known by its MAC address, which the core has no matcher
// for, it left by the core's default route. A nat binding to the address it already goes to, made one
// step before the redirect, ends the nat chains for the connection and the mark routes it (wr_corepin
// does the same for the fast DNS plane). A block zone the core can match stays with the core, which
// refuses the connection at once. "" without a TUN or such a zone.
func (pl *Plan) keepScoped() string {
	if pl.CoreTun == "" || pl.CorePinActive() {
		return ""
	}
	kind := map[string]EgressKind{}
	for _, e := range pl.Egresses {
		kind[e.Tag] = e.Kind
	}
	marks, lines := map[uint32]bool{}, []string(nil)
	for _, z := range pl.Zones {
		switch {
		case !z.SrcScoped || z.NDMPolicy != "" || z.Mark == 0:
		case kind[z.EgressTag] != EgressBlackhole:
			marks[z.Mark] = true
		case len(z.SrcMAC)+len(z.SrcIface) > 0:
			for _, m := range zoneMatches(z) {
				lines = append(lines, fmt.Sprintf("%s meta mark & %s == %s", m, hexMark(pl.Mask), hexMark(z.Mark)))
			}
		}
	}
	for _, e := range pl.Egresses {
		if marks[e.Mark] {
			marks[e.Mark] = false
			lines = append(lines, fmt.Sprintf("meta mark & %s == %s", hexMark(pl.Mask), hexMark(e.Mark)))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\tchain wr_keep {\n\t\ttype nat hook prerouting priority dstnat - 1; policy accept;\n")
	b.WriteString("\t\tmeta l4proto != tcp return\n\t\ttcp dport 53 return\n\t\tfib daddr type local return\n") // DNS: generator/routerdns.go
	for _, l := range lines {
		fmt.Fprintf(&b, "\t\t%s meta nfproto ipv4 dnat ip to ip daddr\n\t\t%s meta nfproto ipv6 dnat ip6 to ip6 daddr\n", l, l)
	}
	b.WriteString("\t}\n")
	return b.String()
}

// RenderOffload renders the Phase-1b flow-offload (flowtable + the mark-gated wr_offload chain) as an
// INCREMENTAL nft program added to the table RenderNft already created. Apply runs it as a SEPARATE,
// best-effort `nft -f -` AFTER the core plane succeeds, so a kernel without CONFIG_NF_FLOW_TABLE
// (flowtable rejected) or a NIC that can't do `flags offload` (hw rejected) degrades offload alone and
// never bricks routing. Returns "" when no flowtable is configured. The forward chain returns for any
// owned mark bit of the packet or its flow (carve-outs keep their per-packet PBR); only general (mark 0)
// tcp/udp is offloaded.
// Torn down with the whole table by RenderTeardown's `delete table` (both live in table inet pl.Table).
func (pl *Plan) RenderOffload() string {
	ft := pl.Flowtable
	if ft == nil || len(ft.Devices) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "add flowtable inet %s ft { hook ingress priority filter - 1; devices = { %s };",
		pl.Table, strings.Join(ft.Devices, ", "))
	if ft.HW {
		b.WriteString(" flags offload;")
	}
	b.WriteString(" }\n")
	fmt.Fprintf(&b, "add chain inet %s wr_offload { type filter hook forward priority filter - 1; policy accept; }\n", pl.Table)
	fmt.Fprintf(&b, "add rule inet %s wr_offload meta mark & %s != 0x0 return\n", pl.Table, hexMark(pl.Mask))
	fmt.Fprintf(&b, "add rule inet %s wr_offload ct mark & %s != 0x0 return\n", pl.Table, hexMark(pl.Mask)) // an IPv6 reply carries no mark
	fmt.Fprintf(&b, "add rule inet %s wr_offload meta l4proto { tcp, udp } flow add @ft\n", pl.Table)
	return b.String()
}

func (pl *Plan) markByKind(k EgressKind) uint32 {
	for _, e := range pl.Egresses {
		if e.Kind == k {
			return e.Mark
		}
	}
	return 0
}

// ipRuleExclude is a destination CIDR pinned to the main table at a given priority.
type ipRuleExclude struct {
	CIDR     string
	Priority int
}

// privateExcludes returns ip-rule exclusions that keep LAN/private-destination traffic
// on the main table, just BELOW the fwmark rules. Without them the CONNMARK-restore
// re-marks an established flow's RETURN packets (internet→LAN) with the tunnel mark, and
// since each table holds only `default dev <tunnel>`, the reply to a LAN client loops
// back out the tunnel instead of reaching it — a real SYN_RECV stall seen live on the
// Keenetic. RFC1918 dsts never belong on a tunnel egress (the censored sets are public),
// so this is safe; priorities sit just under RulePref so they win over the fwmark rules.
//
// These unscoped rules remain the KeeneticOS ipset plane's. The nft plane scopes its pin to its own
// marks (privatePinRules) and only names these to remove them (LegacyPrivatePinDels).
func privateExcludes(opt Options) []ipRuleExclude {
	return excludesFor(opt, planePrivateV4)
}

// planePrivateV4 and planePrivateV6 are the destinations the plane never sends to a tunnel table:
// the ip rules above the fwmark rules look them up in the main table. The kill-switch guard lets the
// same destinations through before any of its drops, from these same lists.
var (
	planePrivateV4 = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	planePrivateV6 = []string{"fc00::/7", "fe80::/10"}
)

// privateExcludesV6 is the IPv6 analogue: ULA + link-local stay on the main table so a
// v6 LAN/local-dst reply isn't re-marked onto a tunnel table (same loop the v4 exclusion
// prevents). Emitted only when the plan actually marks v6.
func privateExcludesV6(opt Options) []ipRuleExclude {
	return excludesFor(opt, planePrivateV6)
}

func excludesFor(opt Options, cidrs []string) []ipRuleExclude {
	opt.withDefaults()
	out := make([]ipRuleExclude, len(cidrs))
	for j, c := range cidrs {
		out[j] = ipRuleExclude{c, opt.RulePref - len(cidrs) + j}
	}
	return out
}

// privatePinPref is where the nft plane pins the private destinations to the main table: ahead of
// the egress rules (RulePref+i), after the unpin carve-out (RulePref-6, -5). The KeeneticOS policy
// backstop's RulePref-4 is an ipset-plane rule and never on this plane.
//
// It is NOT the legacy pins' RulePref-3..-1 on purpose: a legacy del (`ip rule del to <cidr> lookup
// main priority <p>`, carried by an older build's teardown and run as a retire AFTER this build's
// install) names no fwmark, and the kernel matches an unnamed selector as a wildcard, so at a shared
// priority it would delete the scoped pin it was meant to leave.
func privatePinPref(opt Options) int { return opt.RulePref - 4 }

// privatePinMarks are the marks the private pin applies to: every mark of this plan's egresses (the
// WAN's included, so a packet the plane marked direct routes exactly as before) and the device-scoped
// direct names' mark. Sorted, without 0.
func (pl *Plan) privatePinMarks() []uint32 {
	seen := map[uint32]bool{}
	var out []uint32
	add := func(m uint32) {
		if m != 0 && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	for _, e := range pl.Egresses {
		add(e.Mark)
	}
	if pl.scopedDirectNames() {
		add(ScopedDirectMark)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// privatePinRules renders the private-destination pin for one family as `ip [-6] rule add|del`.
//
// The pin keeps a private destination of a packet this plane MARKED on the main table: the
// L2 restore re-marks a tunnel flow's replies, and an egress table holds only `default dev <tunnel>`,
// so a reply to a LAN client would loop back out the tunnel (see privateExcludes). It used to take
// every packet (`to <cidr> lookup main`, no fwmark) and so overrode foreign routing for private
// destinations the plane never touched: netifd's ip4table rules, mwan3, the pbr package. Scoped to
// the plane's marks (one rule per mark: `ip rule` has no "any bit of the mask" test), an unmarked
// packet now meets whatever rules the router has, exactly as without WayHop, and a marked one takes
// the main table at the same point as before.
func (pl *Plan) privatePinRules(opt Options, v6 bool, verb string) []string {
	opt.withDefaults()
	ip, cidrs := "ip", planePrivateV4
	if v6 {
		ip, cidrs = "ip -6", planePrivateV6
	}
	var out []string
	for _, c := range cidrs {
		for _, m := range pl.privatePinMarks() {
			out = append(out, fmt.Sprintf("%s rule %s to %s fwmark %s/%s lookup main priority %d",
				ip, verb, c, hexMark(m), hexMark(pl.Mask), privatePinPref(opt)))
		}
	}
	return out
}

// lanV6Rules keep the LAN's own public IPv6 networks on the main table for a packet a zone that covers all
// of IPv6 marked: the first packet of a connection from outside to a home server, or from one home
// segment to another, has such a destination and went into the tunnel (IPv4 has the private pins above,
// and a port forward is addressed to the router). A route of the main table counts from /48 on, the
// largest prefix a home is delegated: the default and any broad route through another exit do not.
// What a kill switch covers still never leaves by the provider: the guard asks no route.
func (pl *Plan) lanV6Rules(opt Options, verb string) []string {
	opt.withDefaults()
	public := netip.MustParsePrefix(globalV6)
	tabled := pl.nonWanEgresses()
	covers := false
	for _, z := range pl.Zones {
		for _, c := range z.V6 {
			p, ok := parseZonePrefix(c)
			covers = covers || ok && p.Bits() <= public.Bits() && p.Overlaps(public) &&
				slices.ContainsFunc(tabled, func(e Egress) bool { return e.Tag == z.EgressTag })
		}
	}
	if !covers {
		return nil
	}
	var out []string
	for _, e := range tabled {
		out = append(out, fmt.Sprintf("ip -6 rule %s to %s fwmark %s/%s lookup main suppress_prefixlength 47 priority %d",
			verb, globalV6, hexMark(e.Mark), hexMark(pl.Mask), privatePinPref(opt)))
	}
	return out
}

// LegacyPrivatePinDels removes the unscoped private pins an earlier build installed (`to <cidr>
// lookup main` at RulePref-3..-1, no fwmark). Apply runs them before its install; the exact-artifact
// path retires them from the stored teardown. Absent is the normal outcome.
func (pl *Plan) LegacyPrivatePinDels(opt Options) []string {
	var out []string
	for _, x := range privateExcludes(opt) {
		out = append(out, fmt.Sprintf("ip rule del to %s lookup main priority %d", x.CIDR, x.Priority))
	}
	if pl.hasV6() {
		for _, x := range privateExcludesV6(opt) {
			out = append(out, fmt.Sprintf("ip -6 rule del to %s lookup main priority %d", x.CIDR, x.Priority))
		}
	}
	return out
}

// hasV6 reports whether this plan marks any IPv6 traffic — a bypass-v6 peer OR any zone that
// marks v6 (a v6 dest CIDR, a v6 source CIDR, or a family-agnostic source-only zone whose only
// matcher is iface/mac/port and so applies to BOTH families). Used to gate the symmetric
// ip -6 rule / ip -6 route commands: a v4-only plan must emit no `ip -6` at all.
//
// It MUST stay in exact lockstep with the wr_mark chain (RenderNft): every construct there that
// can set the tunnel mark on a v6 packet needs a matching `ip -6 rule fwmark`, else that marked
// v6 packet finds no fwmark rule, falls through to the main v6 table, and LEAKS to WAN unencrypted.
// The zone half of that test is exactly hasV6Zone() (the Keenetic ipset plane already got it
// right) — reuse it so the nft and ipset planes can never diverge again. (Earlier this checked
// only BypassV6/z.V6, so the SrcV6 and family-agnostic source-only cases leaked v6.)
func (pl *Plan) hasV6() bool {
	return len(pl.BypassV6) > 0 || pl.hasV6Zone()
}

// HasV6 reports whether the plan installs an IPv6 datapath (a v6 zone or a v6 bypass) — i.e.
// whether the ipset/render planes seed a per-table `ip -6 route ... default`. Exported so the
// Keenetic failover cron knows to also elect a v6 default for each table (else a multi-member
// failover moves only the v4 default and the v6 default stays pinned to the dead primary,
// leaking v6 to the WAN once its iface is torn down). Mirrors the v6-seed condition exactly.
func (pl *Plan) HasV6() bool { return pl.hasV6() }

// failClosedMetric is the route metric for a kill-switched egress's blackhole fallback. It must be
// strictly greater than the tunnel route's metric (0) so the `default dev <iface>` route wins while
// the iface is up, and only the blackhole remains once that route is flushed on link-down.
const failClosedMetric = 1000

// failClosedMetricV6 is failClosedMetric for IPv6. The kernel gives an IPv6 route added without a
// metric 1024 (and treats metric 0 as that default), so the v6 `default dev <iface>` route sits at
// 1024 and a blackhole at 1000 sorted AHEAD of it: with the kill switch on, all marked IPv6 was
// dropped while the tunnel was up (measured in WSL: blackhole 1000 listed before dev 1024).
const failClosedMetricV6 = 2048

// RenderIP returns the `ip rule`/`ip route` (and symmetric `ip -6 rule`/`ip -6 route` when the
// plan marks v6) commands to install the plan. WAN-marked traffic (the bypass) needs no rule — it
// falls through to the main table.
//
// The list converges a router that already carries an earlier plane in place, with nothing deleted
// first: routes are `replace`d, an `ip rule add` the kernel answers with "File exists" is
// already installed (the executor accepts that), and the only state a replace cannot overwrite, a
// kill-switch blackhole left in a table whose egress no longer has one, is removed by its own `del`.
// Rules and tables the new plan no longer names are retired after the install.
func (pl *Plan) RenderIP(opt Options) []string {
	opt.withDefaults()
	v6 := pl.hasV6()
	var cmds []string
	cmds = append(cmds, pl.privatePinRules(opt, false, "add")...)
	if v6 {
		cmds = append(cmds, pl.privatePinRules(opt, true, "add")...)
	}
	cmds = append(cmds, pl.unpinCommands(opt, false, "add")...)
	if v6 {
		cmds = append(cmds, pl.unpinCommands(opt, true, "add")...)
		cmds = append(cmds, pl.lanV6Rules(opt, "add")...)
	}
	// The device-scoped direct names' mark (fast DNS plane) looks up the WAN table by a rule of its own
	// at WayHop's priority, as a direct egress's traffic reaches it.
	if pl.scopedDirectNames() {
		pref := opt.RulePref + len(pl.nonWanEgresses())
		cmds = append(cmds, fmt.Sprintf("ip rule add fwmark %s/%s table %d priority %d", hexMark(ScopedDirectMark), hexMark(pl.Mask), opt.WANTable, pref))
		if v6 {
			cmds = append(cmds, fmt.Sprintf("ip -6 rule add fwmark %s/%s table %d priority %d", hexMark(ScopedDirectMark), hexMark(pl.Mask), opt.WANTable, pref))
		}
	}
	// The large lists' tables, after every fwmark rule (routed.go).
	cmds = append(cmds, pl.routedRules(opt, "add")...)
	for i, e := range pl.nonWanEgresses() {
		pref := opt.RulePref + i
		cmds = append(cmds, fmt.Sprintf("ip rule add fwmark %s/%s table %d priority %d",
			hexMark(e.Mark), hexMark(pl.Mask), e.Table, pref))
		if v6 {
			cmds = append(cmds, fmt.Sprintf("ip -6 rule add fwmark %s/%s table %d priority %d",
				hexMark(e.Mark), hexMark(pl.Mask), e.Table, pref))
		}
		switch e.Kind {
		case EgressInterface:
			cmds = append(cmds, fmt.Sprintf("ip route replace default dev %s table %d", e.Iface, e.Table))
			if v6 {
				cmds = append(cmds, fmt.Sprintf("ip -6 route replace default dev %s table %d", e.Iface, e.Table))
			}
			if e.FailClosed {
				// Kill switch: a fail-closed fallback in the SAME table at a high metric. While the
				// tunnel iface is up its `default dev` route (metric 0) wins; if the iface goes down
				// the kernel flushes that route and this blackhole (no iface dependency) catches the
				// fwmark'd traffic and DROPS it — instead of the lookup falling through to the main
				// table (WAN). The high metric keeps it strictly below the live tunnel route.
				// (Verified on-device: busybox iproute2 accepts `blackhole default metric N table N`
				// and orders it below the metric-0 dev route.)
				cmds = append(cmds, fmt.Sprintf("ip route replace blackhole default metric %d table %d", failClosedMetric, e.Table))
				if v6 {
					cmds = append(cmds, fmt.Sprintf("ip -6 route replace blackhole default metric %d table %d", failClosedMetricV6, e.Table))
				}
			} else {
				// No kill switch on this egress. The table is not flushed before the install, so a
				// blackhole an earlier plane put here (its kill switch since turned off, or another egress
				// that held this table) would keep dropping the traffic the operator now wants to fall
				// back to the WAN. Usually absent; the executor accepts that.
				cmds = append(cmds, fmt.Sprintf("ip route del blackhole default metric %d table %d", failClosedMetric, e.Table))
				if v6 {
					cmds = append(cmds, fmt.Sprintf("ip -6 route del blackhole default metric %d table %d", failClosedMetricV6, e.Table))
				}
			}
		case EgressBlackhole:
			cmds = append(cmds, fmt.Sprintf("ip route replace blackhole default table %d", e.Table))
			if v6 {
				// `replace` (not `add`) for idempotency, matching every sibling route line — `add`
				// errors `RTNETLINK: File exists` on a re-assert that skips the preceding flush.
				cmds = append(cmds, fmt.Sprintf("ip -6 route replace blackhole default table %d", e.Table))
			}
		}
	}
	return cmds
}

// ipTeardown returns just the `ip rule`/`ip route` removal commands (no nft).
func (pl *Plan) ipTeardown(opt Options) []string {
	opt.withDefaults()
	v6 := pl.hasV6()
	var cmds []string
	for i, e := range pl.nonWanEgresses() {
		pref := opt.RulePref + i
		cmds = append(cmds, fmt.Sprintf("ip rule del fwmark %s/%s table %d priority %d",
			hexMark(e.Mark), hexMark(pl.Mask), e.Table, pref))
		if v6 {
			cmds = append(cmds, fmt.Sprintf("ip -6 rule del fwmark %s/%s table %d priority %d",
				hexMark(e.Mark), hexMark(pl.Mask), e.Table, pref))
		}
		cmds = append(cmds, fmt.Sprintf("ip route flush table %d", e.Table))
		if v6 {
			cmds = append(cmds, fmt.Sprintf("ip -6 route flush table %d", e.Table))
		}
	}
	if pl.scopedDirectNames() {
		pref := opt.RulePref + len(pl.nonWanEgresses())
		cmds = append(cmds, fmt.Sprintf("ip rule del fwmark %s/%s table %d priority %d", hexMark(ScopedDirectMark), hexMark(pl.Mask), opt.WANTable, pref))
		if v6 {
			cmds = append(cmds, fmt.Sprintf("ip -6 rule del fwmark %s/%s table %d priority %d", hexMark(ScopedDirectMark), hexMark(pl.Mask), opt.WANTable, pref))
		}
	}
	cmds = append(cmds, pl.routedRules(opt, "del")...)
	cmds = append(cmds, pl.routedFlush(opt)...)
	cmds = append(cmds, pl.unpinCommands(opt, false, "del")...)
	if v6 {
		cmds = append(cmds, pl.lanV6Rules(opt, "del")...)
		cmds = append(cmds, pl.unpinCommands(opt, true, "del")...)
	}
	cmds = append(cmds, pl.privatePinRules(opt, false, "del")...)
	if v6 {
		cmds = append(cmds, pl.privatePinRules(opt, true, "del")...)
	}
	return cmds
}

// RenderTeardown returns the commands to remove everything RenderNft/RenderIP installed.
func (pl *Plan) RenderTeardown(opt Options) []string {
	cmds := []string{fmt.Sprintf("nft delete table inet %s", pl.Table)}
	if len(pl.DlistSets()) > 0 {
		cmds = append(cmds, fmt.Sprintf("nft delete table inet %s", pl.DNSTable()))
	}
	return append(cmds, pl.ipTeardown(opt)...)
}

// masqIfaces returns the unique kernel tunnel ifnames that need a forwarded-LAN MASQUERADE.
// The set is plan.MasqIfaces (populated by Compile from all enabled EngineExternal endpoints)
// so an adopted tunnel that only carries IPv6 CIDRs — filtered from zones by the v4-only
// posture — still gets a MASQUERADE rule. Empty for plans with no external-interface endpoints.
func (pl *Plan) masqIfaces() []string { return pl.MasqIfaces }

// masqWanIfaces returns the unique WAN uplink ifnames that need the WAN-fallback forwarded-LAN
// MASQUERADE: any EgressWAN egress that carries a concrete Iface (a no-kill-switch / failover
// fallback that routes WR-marked forwarded traffic out the WAN netdev rather than the main-table
// fall-through). Empty for every current plan — Compile leaves EgressWAN.Iface "" — so the nft
// output is byte-identical to today (the no-op the render/render_masq goldens depend on). Any
// iface already covered by the tunnel-masquerade lines (`skip`) is dropped so the WAN line is
// never a duplicate of a tunnel line, and the result is de-duped + stable-sorted for determinism.
func (pl *Plan) masqWanIfaces(skip []string) []string {
	skipped := make(map[string]bool, len(skip))
	for _, s := range skip {
		skipped[s] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range pl.Egresses {
		if e.Kind != EgressWAN || e.Iface == "" || skipped[e.Iface] || seen[e.Iface] {
			continue
		}
		seen[e.Iface] = true
		out = append(out, e.Iface)
	}
	sort.Strings(out)
	return out
}

// mssIfaces returns unique sorted kernel tunnel ifnames needing TCP MSS clamping — every
// EgressInterface egress in this plan. Derives directly from pl.Egresses so it is
// self-consistent independent of whether MasqIfaces was populated by Compile.
//
// A plan with a fastest list's own egress also clamps on every enabled kernel tunnel (MasqIfaces):
// that egress's device is only the first candidate, and the runtime elector points the table at the
// others, whose SYNs would leave with the LAN's MSS. Only such a plan: an applied artifact is
// validated byte for byte against a re-render of its own plan (validExactKernelPresentArtifact), so
// the render of every plan that exists on a router today must not move. A group's later members are
// the same gap, left for the day the artifact carries a render version.
func (pl *Plan) mssIfaces() []string {
	seen := map[string]bool{}
	var out []string
	add := func(iface string) {
		if iface != "" && !seen[iface] {
			seen[iface] = true
			out = append(out, iface)
		}
	}
	lists := false
	for _, e := range pl.Egresses {
		if e.Kind == EgressInterface {
			add(e.Iface)
			// Every device the elector may point this table at: a group moved to its
			// fastest member sent that member's SYNs out unclamped. Recorded by Compile; a plan
			// stored before the field has none, so its render does not move.
			for _, d := range e.Ifaces {
				add(d)
			}
			if _, ok := model.ListEgressID(e.Tag); ok {
				lists = true
			}
		}
	}
	if lists {
		for _, iface := range pl.MasqIfaces {
			add(iface)
		}
	}
	sort.Strings(out)
	return out
}

// nonWanEgresses returns interface/blackhole egresses in stable (mark) order.
func (pl *Plan) nonWanEgresses() []Egress {
	var out []Egress
	for _, e := range pl.Egresses {
		if e.Kind != EgressWAN {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mark < out[j].Mark })
	return out
}
