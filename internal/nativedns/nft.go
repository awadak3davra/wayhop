package nativedns

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Reading the firewall through nftables, for routers that have no iptables binary.
//
// The effective-path detector derived Hijack53 and DoHBypassBlocked from `iptables -S` alone. On a
// modern OpenWrt running fw4 there may be no iptables at all — so every probe came back empty and the detector would report the redirect as absent. Reporting
// that the firewall could not be read keeps the answer honest; this makes it unnecessary in the
// common case.
//
// Parsing `nft list ruleset` is not the same job as scanning `iptables -t nat -S`. That command
// prints ONLY the nat table, so any matching line is by definition a nat rule. nft prints
// everything — filter, nat, mangle, every table — so a `dport 53` line means nothing until you know
// which chain it sits in. This tracks the chain and its hook, and only counts a redirect that is
// actually in a nat prerouting chain.

var (
	// `chain dstnat {` / `chain prerouting {`
	reNftChain = regexp.MustCompile(`^\s*chain\s+(\S+)\s*\{`)
	// `type nat hook prerouting priority dstnat; policy accept;`
	reNftHook = regexp.MustCompile(`type\s+(\w+)\s+hook\s+(\w+)`)
	// `udp dport 53`, `tcp dport { 53, 5353 }`, `dport 53-54` — the port may be a set or a range.
	reNftDport53  = regexp.MustCompile(`\bdport\s+(?:\{[^}]*\b53\b[^}]*\}|53\b)`)
	reNftDport853 = regexp.MustCompile(`\bdport\s+(?:\{[^}]*\b853\b[^}]*\}|853\b)`)
	// `redirect to :41100`, `redirect to 41100`
	reNftRedirect = regexp.MustCompile(`\bredirect\s+to\s+:?(\S+?)\b`)
	// `dnat to 192.168.50.1:5353`, `dnat ip to 10.0.0.1:53`
	reNftDnat = regexp.MustCompile(`\bdnat\s+(?:ip6?\s+)?to\s+(\S+)`)
	// A rule that stops traffic rather than steering it.
	//
	// The jump form is how fw4 actually writes a reject: the rule reads `tcp dport 853 counter jump
	// handle_reject`, and `\breject\b` does not match inside `handle_reject` because the underscore
	// is a word character. Measured on the reference OpenWrt router, where every :853 rule the https-dns-proxy
	// package installs takes that shape — so DoT handling went undetected on the router family this
	// matters most for. That erred safe, which is why it survived; it still made the page say DoT was
	// unhandled on a router that rejects it.
	reNftDrop = regexp.MustCompile(`\b(drop|reject)\b|\bjump\s+handle_(reject|drop)\b`)

	// :443, including the `dport { 443, 853 }` set form fw4 and hand-written tables both use.
	reNftDport443 = regexp.MustCompile(`\bdport\s+(?:\{[^}]*\b443\b[^}]*\}|443\b)`)
	// A destination RESTRICTION: an address set (`ip daddr @doh_v4`) or a literal address. DoH rides
	// ordinary HTTPS, so the port alone says nothing — the only way to constrain it without breaking
	// the web is to name the resolvers. Requiring the restriction is also what keeps an unrelated
	// blanket :443 rule out: the reference OpenWrt router rejects `udp dport 443` from the LAN to force TCP for
	// QUIC, which has nothing to do with DNS and would otherwise read as DoH blocking.
	reNftDaddrSet = regexp.MustCompile(`\bip6?\s+daddr\s+(?:@\S+|[0-9a-fA-F:.]+(?:/\d+)?)`)
)

// NftFindings is what a ruleset dump established about the DNS path.
type NftFindings struct {
	Hijack53   bool   // a nat prerouting rule forces LAN :53 somewhere local
	Hijack53To string // where it sends it (port or host:port), when the rule says
	DoTHandled bool   // some rule drops, rejects or redirects :853
	// DoHHandled reports a rule that constrains :443 TO NAMED DESTINATIONS — the resolver set form.
	// It is separate from DoTHandled because the two are different escape hatches and only one of
	// them is closable by port. A ruleset that rejects :853 says nothing about a client resolving
	// over ordinary HTTPS, and the https-dns-proxy package adds those :853 rules on every OpenWrt
	// that installs it, so treating them as DoH handling would clear the leak verdict by default.
	DoHHandled bool
	Parsed     bool // the dump looked like an nft ruleset at all
	// Guards4 and Guards6 say which interfaces a counted :53 redirect takes plain DNS from, for each
	// address family. A rule in an inet table says nothing about IPv6 once it is narrowed to IPv4,
	// and the redirect fw4 writes by default is (`meta nfproto ipv4`). Hijack53 is the IPv4 answer.
	Guards4, Guards6 NftGuard
}

// NftGuard is the interfaces redirects take plain DNS from: the ones they name, every one (a rule
// bound to none), or every one but those a rule excludes.
type NftGuard struct {
	Any    bool
	Ifaces []string
	But    [][]string // one entry per "all but these" binding; a name ending in * is a prefix
}

// Names reports that a redirect is bound to iface by name.
func (g NftGuard) Names(iface string) bool { return slices.Contains(g.Ifaces, iface) }

// Covers reports that a redirect takes iface: by name, or by a binding that does not leave it out.
func (g NftGuard) Covers(iface string) bool {
	if g.Any || g.Names(iface) {
		return true
	}
	for _, but := range g.But {
		if !nftNamed(but, iface) {
			return true
		}
	}
	return false
}

func (g *NftGuard) add(a nftArrival) {
	switch {
	case a.iface != "":
		if !g.Names(a.iface) {
			g.Ifaces = append(g.Ifaces, a.iface)
		}
	case len(a.except) > 0:
		g.But = append(g.But, a.except)
	default:
		g.Any = true
	}
}

var (
	// `table inet fw4 {`
	reNftTable = regexp.MustCompile(`^\s*table\s+(\w+)\s+(\S+)\s*\{`)
	// A rule that can only match one family: `meta nfproto ipv4`, an address or header match of that
	// family, or a NAT statement for it (`dnat ip to`, which in an inet table translates IPv4 alone).
	reNftV4Only = regexp.MustCompile(`\bnfproto\s+ipv4\b|\bip\s+(?:saddr|daddr|protocol)\b|\b[ds]nat\s+ip\s`)
	reNftV6Only = regexp.MustCompile(`\bnfproto\s+ipv6\b|\bip6\s+(?:saddr|daddr|nexthdr)\b|\b[ds]nat\s+ip6\s`)
	// `iifname "br-lan"`, `iif "br-lan"`, `iifname { "br-lan", "br-guest" }`, `iifname != "wan"`,
	// `iifname @lan_devices`, `iifname vmap { ... }`
	reNftIif    = regexp.MustCompile(`\biif(?:name)?\s+(!=\s*)?("[^"]*"|\{[^}]*\}|\S+)`)
	reNftQuoted = regexp.MustCompile(`"([^"]*)"`)
	// A redirect for the clients of one source prefix is not one for the interface.
	reNftV6Saddr = regexp.MustCompile(`\bip6\s+saddr\b`)
)

// nftBinding is what a rule says about the input interface.
type nftBinding struct {
	bound   bool     // the rule matches on the input interface at all
	names   []string // the names it gives; one ending in * is a prefix
	negated bool     // `!=`: every interface but those
	opaque  bool     // given in a way this does not read (a named set, a map)
}

func nftBindingOf(rule string) nftBinding {
	m := reNftIif.FindStringSubmatch(rule)
	if m == nil {
		return nftBinding{}
	}
	b := nftBinding{bound: true, negated: m[1] != ""}
	if !strings.HasPrefix(m[2], `"`) && !strings.HasPrefix(m[2], "{") {
		b.opaque = true
		return b
	}
	for _, q := range reNftQuoted.FindAllStringSubmatch(m[2], -1) {
		// A * anywhere but the end is not a form nft prints; read as not read.
		if q[1] == "" || strings.Contains(strings.TrimSuffix(q[1], "*"), "*") {
			b.opaque = true
			return b
		}
		b.names = append(b.names, q[1])
	}
	b.opaque = len(b.names) == 0
	return b
}

// nftNamed reports that iface is one of names, a name ending in * standing for its prefix.
func nftNamed(names []string, iface string) bool {
	for _, n := range names {
		if p, ok := strings.CutSuffix(n, "*"); ok && strings.HasPrefix(iface, p) || n == iface {
			return true
		}
	}
	return false
}

// sortedKeys is a map's keys in order, so what is read from a ruleset does not depend on map order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// reNftJump matches `jump <chain>` / `goto <chain>` — how fw4 reaches its per-zone rules.
var reNftJump = regexp.MustCompile(`\b(?:jump|goto)\s+([A-Za-z0-9_.-]+)`)

// nftChain is one parsed chain: what hooks it (if anything), what it jumps to, and its rules.
type nftChain struct {
	name   string
	table  string // the table line it sits under, so a jump is followed inside its own table
	kind   string // nat | filter | route | "" when the chain is a regular one
	hook   string // prerouting | output | … ; "" for a regular chain
	family string // inet | ip | ip6 | … of its table; "" when the dump shows no table line
	jumps  []nftJump
	rules  []string
}

// nftJump is one jump or goto and the rule it is in, which says what gets to take it.
type nftJump struct {
	to, line string
}

// nftArrival is one way packets get to a chain: of which address families, and from which input
// interface. iface is the one interface when a rule on the way named it; except lists the ones
// excluded by `!=` when none was named. opaque says a rule on the way narrowed the interface in a way
// not read, and part6 that it took IPv6 from one source prefix only: either way the redirect behind
// it exists, but is no proof that an interface is covered.
type nftArrival struct {
	iface  string
	except []string
	opaque bool
	part6  bool
	v4, v6 bool
}

func (a nftArrival) id() string {
	return fmt.Sprintf("%s\x00%s\x00%t%t%t%t", a.iface, strings.Join(a.except, ","), a.opaque, a.part6, a.v4, a.v6)
}

// takesIPv4 and takesIPv6 report whether a rule of this chain can match a packet of that family. A
// dump with no table line is read as it always was: both families.
func (c *nftChain) takesIPv4(rule string) bool {
	return (c.family == "" || c.family == "inet" || c.family == "ip") && !reNftV6Only.MatchString(rule)
}

func (c *nftChain) takesIPv6(rule string) bool {
	return (c.family == "" || c.family == "inet" || c.family == "ip6") && !reNftV4Only.MatchString(rule)
}

// through is what is left of an arrival after a rule of this chain matched it: the families the rule
// takes, from the interfaces it names. Empty when the rule cannot match what arrived.
func (c *nftChain) through(a nftArrival, rule string) []nftArrival {
	a.v4, a.v6 = a.v4 && c.takesIPv4(rule), a.v6 && c.takesIPv6(rule)
	if !a.v4 && !a.v6 {
		return nil
	}
	a.part6 = a.part6 || reNftV6Saddr.MatchString(rule)
	b := nftBindingOf(rule)
	switch {
	case !b.bound:
		return []nftArrival{a}
	case b.opaque:
		a.opaque = true
		return []nftArrival{a}
	case a.iface != "":
		// Already down to one interface: the rule takes it or does not.
		if nftNamed(b.names, a.iface) == b.negated {
			return nil
		}
		return []nftArrival{a}
	case b.negated:
		a.except = append(append([]string(nil), a.except...), b.names...)
		return []nftArrival{a}
	}
	var out []nftArrival
	for _, n := range b.names {
		next := a
		switch {
		case strings.HasSuffix(n, "*"):
			next.opaque = true // a prefix names no interface this can list
		case nftNamed(a.except, n):
			continue
		default:
			next.iface, next.except = n, nil
		}
		out = append(out, next)
	}
	return out
}

// DetectFromNft reads `nft list ruleset` output.
//
// Parsed reports whether the input was recognisably a ruleset — an empty string, an error message
// or the output of a different command must not be read as "no rules exist", which is the same
// absence-as-evidence mistake the rest of this file exists to avoid.
//
// Reachability, not membership. The first version of this asked whether a :53 redirect sat IN a
// chain hooked to nat prerouting, which is not how fw4 is built: the base `dstnat` chain holds only
// `iifname "br-lan" jump dstnat_lan`, and the redirect lives in `dstnat_lan`, a regular chain with
// no hook of its own. On the reference OpenWrt router that made the detector report hijack53=false while 309,402
// UDP packets had gone through that exact rule, and the DNS page told the user their clients could
// bypass the router's DNS — the precise opposite of what the firewall was doing. Every fixture had
// agreed with it, because every fixture shared the same wrong model of fw4.
//
// So the ruleset is parsed into chains first, the set reachable from a nat/prerouting base chain is
// computed by following jump and goto, and only then are the rules in that set examined. Following
// jumps from ANY chain would be the opposite error: a redirect reached only from the OUTPUT hook is
// the router redirecting its own traffic, not forcing the LAN through itself.
func DetectFromNft(ruleset string) NftFindings {
	var f NftFindings
	if !strings.Contains(ruleset, "table ") && !strings.Contains(ruleset, "chain ") {
		return f
	}
	f.Parsed = true

	// Keyed by table and name. Chain names repeat across tables (an `ip nat` and an `ip6 nat` table
	// both hold PREROUTING; WayHop's own table and fw4 both hold a prerouting chain), and by name
	// alone the table listed last replaced the others.
	chains := map[string]*nftChain{}
	key := func(table, name string) string { return table + "\x00" + name }
	var cur *nftChain
	family, table := "", ""

	for _, raw := range strings.Split(ruleset, "\n") {
		ln := strings.TrimSpace(raw)
		if ln == "" {
			continue
		}
		if m := reNftTable.FindStringSubmatch(raw); m != nil {
			family, table = m[1], m[1]+" "+m[2]
			continue
		}
		if m := reNftChain.FindStringSubmatch(raw); m != nil {
			c := &nftChain{name: m[1], table: table, family: family}
			chains[key(table, m[1])] = c
			cur = c
			continue
		}
		if strings.HasPrefix(ln, "}") {
			cur = nil
			continue
		}
		if cur == nil {
			continue
		}
		if m := reNftHook.FindStringSubmatch(ln); m != nil {
			cur.kind, cur.hook = m[1], m[2]
			continue
		}
		if m := reNftJump.FindStringSubmatch(ln); m != nil {
			cur.jumps = append(cur.jumps, nftJump{to: m[1], line: ln})
		}
		cur.rules = append(cur.rules, ln)

		// DoT handling is chain-agnostic: dropping :853 in an input or forward chain counts, and so
		// does redirecting it in nat. Anything that touches the port is the router taking a position.
		if reNftDport853.MatchString(ln) &&
			(reNftDrop.MatchString(ln) || reNftRedirect.MatchString(ln) || reNftDnat.MatchString(ln)) {
			f.DoTHandled = true
		}
		// The destination restriction is required, not incidental: without it every blanket :443
		// rule on the box would read as DoH blocking.
		if reNftDport443.MatchString(ln) && reNftDaddrSet.MatchString(ln) &&
			(reNftDrop.MatchString(ln) || reNftRedirect.MatchString(ln) || reNftDnat.MatchString(ln)) {
			f.DoHHandled = true
		}
	}

	// Walk out from every base chain that hooks nat prerouting. The name fallback stays for dumps
	// that omit the hook declaration, but it is now only a seed — the jump graph does the rest.
	//
	// What is carried along is how packets arrive: a jump taken only from one interface, or only by
	// IPv4, brings only that to the chain behind it. fw4 binds its redirect that way (`iifname
	// "br-lan" jump dstnat_lan`), so the interface a redirect guards is on the jump, not on the rule.
	arrivals := map[string][]nftArrival{}
	seen := map[string]bool{}
	var walk func(string, int, nftArrival)
	walk = func(k string, depth int, a nftArrival) {
		c := chains[k]
		id := k + "\x00" + a.id()
		// depth cap: a ruleset may contain a jump cycle
		if c == nil || depth > 16 || seen[id] {
			return
		}
		seen[id] = true
		arrivals[k] = append(arrivals[k], a)
		for _, j := range c.jumps {
			for _, next := range c.through(a, j.line) {
				walk(key(c.table, j.to), depth+1, next)
			}
		}
	}
	for _, k := range sortedKeys(chains) {
		c := chains[k]
		seed := (c.kind == "nat" && c.hook == "prerouting") ||
			(c.kind == "" && (c.name == "dstnat" || c.name == "prerouting"))
		if seed {
			walk(k, 0, nftArrival{v4: true, v6: true})
		}
	}

	for _, k := range sortedKeys(arrivals) {
		c := chains[k]
		for _, ln := range c.rules {
			if !reNftDport53.MatchString(ln) {
				continue
			}
			to := ""
			if m := reNftRedirect.FindStringSubmatch(ln); m != nil {
				to = strings.TrimPrefix(m[1], ":")
			} else if m := reNftDnat.FindStringSubmatch(ln); m != nil {
				to = m[1]
			} else {
				continue
			}
			for _, a := range arrivals[k] {
				for _, got := range c.through(a, ln) {
					if got.v4 {
						// For IPv4 a redirect behind a binding that was not read still exists, and
						// is taken for every interface: each is then checked for IPv6.
						g4 := got
						if g4.opaque && g4.iface == "" {
							g4.except = nil
						}
						f.Guards4.add(g4)
						f.Hijack53 = true
						if f.Hijack53To == "" {
							f.Hijack53To = to
						}
					}
					// For IPv6 only what is known to cover an interface counts.
					if got.v6 && !got.opaque && !got.part6 {
						f.Guards6.add(got)
					}
				}
			}
		}
	}
	return f
}
