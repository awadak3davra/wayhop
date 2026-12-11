package pbr

import (
	"net/netip"
	"sort"
	"strings"
)

// refuse.go: names the router's resolver refuses instead of resolving (Plan.RefusedNames,
// Plan.RefuseAllNames).
//
// The core guard's form (server/corefreeform.go) blocks a kill-switched list or rule whose tunnel only
// sing-box carried. Its addresses are blocked by the plane like any block list's, but its NAMES would
// otherwise be looked up by the router's own resolver, by the provider's path and often in the clear,
// where the committed configuration had them answered by sing-box through the kill-switched tunnel
// (which failed closed when the tunnel was down). The same holds for the queries a DNS server reached
// through a kill-switched tunnel answered. The plane's dnsmasq file (the OpenWrt fast snippet, the
// KeeneticOS policy file) therefore says `address=/name/` for each such name, and `address=/#/` when
// the default server itself was the kill-switched one.
//
// The answer is NXDOMAIN, for the name and every name under it, for every query type. It is the only
// refusal dnsmasq can give per name (an empty address= and an empty server= both mean NXDOMAIN; there
// is no per-name REFUSED), and it is the stronger one: a stub resolver or dnsmasq itself that gets
// REFUSED or SERVFAIL moves on to its next server, which is exactly the fallback a kill switch forbids,
// while NXDOMAIN is final. A more specific line of the same file or the router's own configuration
// (the canary, a split-DNS `server=/lan/...` row) still wins over `address=/#/`, as dnsmasq matches the
// longest name; a refused name's own nftset/ipset/server lines are left out so no line contradicts it.

// RefuseHeader starts the refusal section of a dnsmasq file this package renders. The KeeneticOS
// back-out (server keeneticBackoutPolicy) keeps the section, as it keeps the kill switch pins.
const RefuseHeader = "# Kill switch: these names are refused (NXDOMAIN) while sing-box cannot answer them."

// RefusableNames normalizes names for the refusal lines: lowercased, a leading "*." or "." taken off,
// sorted, de-duplicated, only those dnsmasq takes (ValidDnsmasqName).
func RefusableNames(in []string) []string {
	return validNames(normalizeDomains(in))
}

// UnrefusableNames are the entries of in that name something (not an address, a prefix or a comment)
// and that RefusableNames cannot carry: a single label, a character dnsmasq does not take. A caller
// that must refuse every name refuses the whole plan on any of these rather than leave them resolvable.
func UnrefusableNames(in []string) []string {
	ok := map[string]bool{}
	for _, d := range RefusableNames(in) {
		ok[d] = true
	}
	var out []string
	for _, e := range in {
		e = strings.TrimSpace(e)
		if e == "" || strings.HasPrefix(e, "#") || strings.HasPrefix(e, "!") {
			continue
		}
		if _, err := netip.ParsePrefix(e); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(e); err == nil {
			continue
		}
		n := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(e), "*."), ".")
		if !ok[n] {
			out = append(out, e)
		}
	}
	sort.Strings(out)
	return out
}

// RefusesNames reports a plan whose resolver refuses names.
func (pl *Plan) RefusesNames() bool {
	return pl != nil && (len(pl.RefusedNames) > 0 || pl.RefuseAllNames)
}

// refused is the set of refused names, for leaving them out of the other lines.
func (pl *Plan) refused() map[string]bool {
	out := map[string]bool{}
	if pl == nil {
		return out
	}
	for _, d := range pl.RefusedNames {
		out[d] = true
	}
	return out
}

// refusalLines renders the refusal section: the header, `address=/a/b/.../` lines of at most
// fastDnsmasqLineNames names and maxLine bytes, then `address=/#/` when every name is refused. Nil
// when the plan refuses nothing.
func (pl *Plan) refusalLines(maxLine int) []string {
	if !pl.RefusesNames() {
		return nil
	}
	out := []string{RefuseHeader}
	var cur []string
	size := 0
	flush := func() {
		if len(cur) > 0 {
			out = append(out, "address=/"+strings.Join(cur, "/")+"/")
			cur, size = nil, 0
		}
	}
	fixed := len("address=/") + len("/")
	names := append([]string(nil), pl.RefusedNames...)
	sort.Strings(names)
	for _, d := range names {
		add := len(d)
		if len(cur) > 0 {
			add++
		}
		if len(cur) > 0 && (fixed+size+add > maxLine || len(cur) >= fastDnsmasqLineNames) {
			flush()
			add = len(d)
		}
		cur = append(cur, d)
		size += add
	}
	flush()
	if pl.RefuseAllNames {
		out = append(out, "address=/#/")
	}
	return out
}

// IsRefusalLine reports a line of the refusal section (its header or an `address=` line without an
// address), as RenderFastDnsmasq and DnsmasqIpsetConfig write it.
func IsRefusalLine(line string) bool {
	line = strings.TrimRight(line, "\r\n")
	if line == RefuseHeader {
		return true
	}
	return strings.HasPrefix(line, "address=/") && strings.HasSuffix(line, "/")
}
