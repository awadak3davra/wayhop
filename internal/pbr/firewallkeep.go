package pbr

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// firewallkeep.go keeps the router's own firewall in force over the traffic the proxy core takes.
//
// On OpenWrt the core's TUN captures a device's traffic before the firewall's forward chain sees it:
// TCP is redirected to a port of the router itself, and everything else is routed into the TUN, which
// sing-box adds an accept rule for. So a rule such as "this device has no internet", and a network the
// firewall forwards nowhere, stopped meaning anything while the core ran. The reverse happened as well:
// redirected TCP arrives in the input chain, so a guest network that may use the internet but not the
// router (input REJECT, OpenWrt's own guide) lost all TCP.
//
// KeepFirewall reads the firewall as the kernel has it (fw4's own table) and answers both:
//
//   - a table of WayHop's own, hooked before the core's chains, puts the core's own exemption mark on a
//     new connection the firewall would refuse on its way to the provider. The core then leaves it
//     alone, it reaches the forward chain, and fw4 decides, with its own verdict and counters. Nothing
//     is dropped here, so a wrong guess can only hand a connection back to the firewall.
//   - the zones whose input chain refuses the TCP the core takes over, each of which needs one accept
//     for connections the router itself redirected (fw4 writes the same rule for a zone with a port
//     redirection).
//
// The rules are copied as the kernel prints them, matches and all, in their order, so an exception
// above a block stays an exception and a time window stays one.

// FirewallTable is the nft table (family inet) the copied blocks live in.
const FirewallTable = "wayhop_fw"

// FirewallOpenComment marks the accept rule WayHop adds to an input chain of fw4.
const FirewallOpenComment = "!wayhop: TCP the proxy core takes over"

// FirewallKeep is what one reading of fw4 asks for.
type FirewallKeep struct {
	// Program loads FirewallTable afresh; "" when the firewall refuses nothing the core would take.
	Program string
	// ZonesOnly is Program without the copied rules, for a router whose nft refuses one of them.
	ZonesOnly string
	// Blocks is the names of the copied rules, Zones the networks the firewall lets out
	// nowhere, or by its exceptions alone.
	Blocks, Zones []string
	// Uncopied is the names of blocking rules that cannot be judged outside fw4's own table (an IP set
	// of the firewall's, a rate limit): the core still carries what they block.
	Uncopied []string
	// Unforwarded is the trusted networks (input accepted) the firewall does not forward to the
	// provider. They are left to the core: people take that forwarding away to be left without
	// internet when a tunnel is down, and the core is what they reach it by.
	Unforwarded []string
	// Open is the input chains that need the accept rule, Opened those that have it.
	Open, Opened []string
}

// fwRule is one line of a chain: its matches, its verdict and fw4's name for it.
type fwRule struct {
	match   []string
	verdict string // "accept", "drop", "reject", "jump <chain>", "" when it has none
	name    string
	foreign bool // matches or statements that mean nothing outside the table or in prerouting
}

// fwTokens splits a line of nft's listing at spaces, keeping a quoted string whole.
func fwTokens(line string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for _, r := range line {
		switch {
		case r == '"':
			quoted = !quoted
			cur.WriteRune(r)
		case (r == ' ' || r == '\t') && !quoted:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func parseFWRule(line string) fwRule {
	var r fwRule
	toks := fwTokens(line)
	depth := 0
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if depth == 0 {
			switch t {
			case "comment":
				if i+1 < len(toks) {
					r.name = strings.TrimSpace(strings.TrimPrefix(strings.Trim(toks[i+1], `"`), "!fw4:"))
				}
				return r
			case "counter":
				for i+2 < len(toks) && (toks[i+1] == "packets" || toks[i+1] == "bytes") {
					i += 2
				}
				continue
			case "log":
				for i+2 < len(toks) && (toks[i+1] == "prefix" || toks[i+1] == "level" || toks[i+1] == "group") {
					i += 2
				}
				continue
			case "accept", "drop":
				r.verdict = t
				continue
			case "reject":
				r.verdict = t
				for i+1 < len(toks) && toks[i+1] != "comment" { // reject with tcp reset
					i++
				}
				continue
			case "jump", "goto":
				if i+1 < len(toks) {
					r.verdict = "jump " + toks[i+1]
					i++
				}
				continue
			case "limit", "quota", "set", "oif", "oifname", "vmap", "queue", "return", "continue", "flow", "rt":
				r.foreign = true
			}
		}
		if strings.HasPrefix(t, "@") {
			r.foreign = true
		}
		depth += strings.Count(t, "{") - strings.Count(t, "}")
		r.match = append(r.match, t)
	}
	return r
}

// wide reports a rule that names no device, address, port or hour: it speaks for its whole zone. A rule
// about TCP counts (LuCI writes "TCP and UDP" where nothing was chosen), one about ICMP or UDP alone
// does not.
func (r fwRule) wide() bool {
	for i := 0; i < len(r.match); {
		if r.match[i] != "meta" || i+2 >= len(r.match) || r.match[i+1] != "l4proto" && r.match[i+1] != "nfproto" {
			return false
		}
		key, vals := r.match[i+1], []string{r.match[i+2]}
		i += 3
		if vals[0] == "{" {
			for vals = nil; i < len(r.match) && r.match[i] != "}"; i++ {
				vals = append(vals, strings.TrimSuffix(r.match[i], ","))
			}
			i++
		}
		if key == "l4proto" && !slices.Contains(vals, "tcp") {
			return false
		}
	}
	return true
}

func (r fwRule) line(tail string) string {
	return strings.TrimSpace(strings.Join(r.match, " ") + " " + tail)
}

// fwChains reads the chains out of `nft list table inet fw4`.
func fwChains(listing string) map[string][]fwRule {
	out := map[string][]fwRule{}
	chain := ""
	for _, raw := range strings.Split(listing, "\n") {
		ln := strings.TrimSpace(raw)
		if name, ok := strings.CutPrefix(ln, "chain "); ok && strings.HasSuffix(name, "{") {
			chain = strings.TrimSpace(strings.TrimSuffix(name, "{"))
			out[chain] = []fwRule{}
			continue
		}
		switch {
		case chain == "" || ln == "" || strings.HasPrefix(ln, "type "):
		case ln == "}":
			chain = ""
		default:
			out[chain] = append(out[chain], parseFWRule(ln))
		}
	}
	return out
}

// towards splits fw4's per-zone verdict chains: reject_to_wan is ("reject", "wan").
func towards(verdict string) (what, zone string) {
	target, ok := strings.CutPrefix(verdict, "jump ")
	if !ok {
		return "", ""
	}
	for _, w := range []string{"accept", "reject", "drop"} {
		if z, ok := strings.CutPrefix(target, w+"_to_"); ok {
			return w, z
		}
	}
	return "", ""
}

// KeepFirewall reads `nft list table inet fw4`. provider is the zones that face the provider, mark the
// core's exemption mark, planeMask and tunnelMarks the routing plane's marks of its kernel tunnels: a
// connection the kernel sends into a tunnel never meets the core, and its connmark is the plane's.
func KeepFirewall(listing string, provider map[string]bool, mark, planeMask uint32, tunnelMarks []uint32) FirewallKeep {
	var k FirewallKeep
	chains := fwChains(listing)
	if len(chains["forward"]) == 0 {
		return k
	}
	held := fmt.Sprintf("ct mark set %s return", hexMark(mark))
	// blocks and passes read a verdict as it bears on traffic to the provider.
	blocks := func(r fwRule) bool {
		what, to := towards(r.verdict)
		return r.verdict == "drop" || r.verdict == "reject" || r.verdict == "jump handle_reject" ||
			(what == "reject" || what == "drop") && provider[to]
	}
	passes := func(r fwRule) bool {
		what, to := towards(r.verdict)
		return r.verdict == "accept" || what == "accept" && provider[to]
	}
	// fw4 writes a rule about TCP and UDP as two.
	note := func(names *[]string, name string) {
		if !slices.Contains(*names, name) {
			*names = append(*names, name)
		}
	}
	copied := false
	// copyRule writes the table's own line for r, if r bears on traffic to the provider at all.
	copyRule := func(b *strings.Builder, r fwRule) {
		switch block := blocks(r); {
		case !block && !passes(r):
		case r.foreign:
			if block {
				note(&k.Uncopied, r.name)
			}
		case block:
			fmt.Fprintf(b, "\t\t%s\n", r.line(held))
			note(&k.Blocks, r.name)
			copied = true
		default:
			fmt.Fprintf(b, "\t\t%s\n", r.line("return"))
		}
	}
	var base, baseZones, body, bodyZones strings.Builder
	open := map[string]bool{}
	made := map[string][2]bool{} // zones done: whether they have a chain, and one in ZonesOnly
	for _, d := range chains["forward"] {
		zone, isZone := strings.CutPrefix(d.verdict, "jump forward_")
		if !isZone {
			// A rule for every source zone sits here. The accepts sing-box adds for its own TUN and the
			// established flows' verdict map are not among them.
			if len(d.match) > 0 && !d.wide() && !strings.HasPrefix(d.name, "!") {
				copyRule(&base, d)
			}
			continue
		}
		if provider[zone] || d.foreign || len(d.match) == 0 {
			continue
		}
		name := "wz_" + zone
		if _, done := made[zone]; !done {
			copied = false
			z := readZone(chains, zone, blocks, passes, copyRule)
			tail := ""
			switch {
			case z.out:
			case z.trusted || z.elsewhere:
				if !z.some {
					k.Unforwarded = append(k.Unforwarded, zone)
				}
			default:
				tail = "\t\t" + strings.TrimSuffix(held, " return") + "\n"
				k.Zones = append(k.Zones, zone)
			}
			if !z.trusted && (z.some || z.elsewhere) {
				open["input_"+zone] = true
			}
			// The router answers a device's DNS question itself, whatever server it was sent to, so a
			// rule that keeps devices off other DNS servers has what it wants already.
			dns := ""
			if z.trusted {
				dns = "\t\tmeta l4proto { tcp, udp } th dport 53 return\n"
			}
			made[zone] = [2]bool{copied || tail != "", tail != ""}
			if made[zone][0] {
				fmt.Fprintf(&body, "\tchain %s {\n%s%s%s\t}\n", name, dns, z.rules, tail)
			}
			if made[zone][1] {
				fmt.Fprintf(&bodyZones, "\tchain %s {\n%s\t}\n", name, tail)
			}
		}
		jump := fmt.Sprintf("\t\t%s\n", d.line("jump "+name))
		if made[zone][0] {
			base.WriteString(jump)
		}
		if made[zone][1] {
			baseZones.WriteString(jump)
		}
	}
	k.Program = renderFirewallKeep(body.String(), base.String(), planeMask, tunnelMarks)
	k.ZonesOnly = renderFirewallKeep(bodyZones.String(), baseZones.String(), planeMask, tunnelMarks)
	for name, rules := range chains {
		for _, r := range rules {
			if r.name == FirewallOpenComment {
				k.Opened = append(k.Opened, name)
				break
			}
		}
	}
	for name := range open {
		k.Open = append(k.Open, name)
	}
	sort.Strings(k.Open)
	sort.Strings(k.Opened)
	return k
}

// fwZone is what a zone's chains say about its way to the provider.
type fwZone struct {
	trusted   bool   // its input is accepted: a network the operator lets at the router itself
	out       bool   // everything may leave
	some      bool   // something may
	elsewhere bool   // it is forwarded to a zone that is neither its own nor the provider's
	rules     string // the rules above the zone's own policy, copied
}

func readZone(chains map[string][]fwRule, zone string, blocks, passes func(fwRule) bool, copyRule func(*strings.Builder, fwRule)) fwZone {
	var z fwZone
	for _, r := range chains["input_"+zone] {
		z.trusted = z.trusted || len(r.match) == 0 && (r.verdict == "accept" || r.verdict == "jump accept_from_"+zone)
	}
	var b strings.Builder
	for _, r := range chains["forward_"+zone] {
		pass := passes(r)
		if what, to := towards(r.verdict); what == "accept" && !pass {
			z.elsewhere = z.elsewhere || to != zone && r.wide()
			continue
		}
		z.some = z.some || pass
		if pass && len(r.match) == 0 {
			z.out = true
			break
		}
		if z.trusted && !r.foreign && r.wide() && blocks(r) {
			break // the whole of a trusted network refused: the same as no forwarding at all
		}
		copyRule(&b, r)
	}
	z.rules = b.String()
	return z
}

// renderFirewallKeep is the table: before the core's chains (dstnat - 1 and later), on a connection's
// first packet only, as fw4 judges it.
func renderFirewallKeep(chains, base string, planeMask uint32, tunnelMarks []uint32) string {
	if base == "" {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %[1]s\ndelete table inet %[1]s\ntable inet %[1]s {\n%[2]s", FirewallTable, chains)
	b.WriteString("\tchain wf_prerouting {\n\t\ttype filter hook prerouting priority dstnat - 2; policy accept;\n")
	b.WriteString("\t\tct state != new return\n\t\tfib daddr type local return\n")
	for _, m := range tunnelMarks {
		fmt.Fprintf(&b, "\t\tmeta mark & %s == %s return\n", hexMark(planeMask), hexMark(m))
	}
	b.WriteString(base)
	b.WriteString("\t}\n}\n")
	return b.String()
}

// RenderFirewallOpen adds the accept rule to the input chains that need it and lack it.
func (k FirewallKeep) RenderFirewallOpen() string {
	have := map[string]bool{}
	for _, c := range k.Opened {
		have[c] = true
	}
	var b strings.Builder
	for _, c := range k.Open {
		if !have[c] {
			fmt.Fprintf(&b, "insert rule inet fw4 %s meta l4proto tcp ct status dnat counter accept comment %q\n", c, FirewallOpenComment)
		}
	}
	return b.String()
}

// RenderFirewallClose deletes the accept rules named in `nft -a list table inet fw4`, except in the
// chains of keep.
func RenderFirewallClose(listing string, keep []string) string {
	kept := map[string]bool{}
	for _, c := range keep {
		kept[c] = true
	}
	var b strings.Builder
	chain := ""
	for _, raw := range strings.Split(listing, "\n") {
		ln := strings.TrimSpace(raw)
		if name, ok := strings.CutPrefix(ln, "chain "); ok {
			chain, _, _ = strings.Cut(name, " ")
			continue
		}
		rule, handle, ok := strings.Cut(ln, " # handle ")
		if ok && chain != "" && !kept[chain] && strings.HasSuffix(rule, `comment "`+FirewallOpenComment+`"`) && isDigits(handle) {
			fmt.Fprintf(&b, "delete rule inet fw4 %s handle %s\n", chain, handle)
		}
	}
	return b.String()
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}
