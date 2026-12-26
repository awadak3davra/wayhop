package generator

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"

	"wayhop/internal/model"
)

// The TUN's auto_redirect takes port 53 along with everything else: a LAN device's question to the
// router, and the router's own resolver asking upstream, both go to the address after the TUN's own,
// where the core expects a hijack-dns rule. WayHop answers clients through dnsmasq (which forwards to
// the core's loopback inbound when the DNS page says so), so nobody answered there: with a proxy running,
// the home network had no DNS unless another package had its own redirect of port 53.
//
// What the redirect leaves alone has to be named: private destinations (the router's own addresses among
// them) and dnsmasq's own packets; the router's other programs are the kernel plane's (pbr: chain
// wr_dns_out). What is left is a LAN device with a resolver of its own on the internet: a rule sends its
// question to the router's resolver, and sing-box 1.14 answers it itself, ahead of the rules.
//
// Private destinations are named only where they leave by the ordinary exit anyway: a default exit that
// is a tunnel may be the way to a private network behind it, and a blocked default covers them. There
// the rule answers every question, and 1.14, which would not get to it, has the redirect of port 53
// switched off (dns_mode). That switch is not used where it can be avoided: it stops an older core, and
// a firmware upgrade can put the feed's 1.13 back in place of a newer core installed by hand. So where the
// default exit is the ordinary one and a rule routes a private range (an office behind a proxy, maybe the
// very range the home uses), the router's own addresses are named one by one: the redirect looks at the
// addresses left out before it looks at port 53, on every core.

// dnsmasqUID is the user OpenWrt runs dnsmasq as (package/network/services/dnsmasq, USERID).
const dnsmasqUID = 453

// privateRanges are where a home router's own addresses are.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

// tunPrefixes are the TUN's own addresses with their prefixes.
func tunPrefixes(tun map[string]any) []netip.Prefix {
	var out []netip.Prefix
	addrs, _ := tun["address"].([]string)
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// routerDNSRule sends the questions the redirect took to the router's resolver.
func routerDNSRule(tun map[string]any) map[string]any {
	var at []string
	for _, p := range tunPrefixes(tun) {
		if next := p.Addr().Next(); next.IsValid() {
			at = append(at, netip.PrefixFrom(next, next.BitLen()).String())
		}
	}
	if len(at) == 0 {
		return nil
	}
	return map[string]any{"inbound": []string{"tun-in"}, "ip_cidr": at, "port": []int{53},
		"action": "route", "outbound": model.OutboundDirect, "override_address": "127.0.0.1", "override_port": 53}
}

// privateBehindTunnel reports a private network the profile reaches by name, so that no rule says its
// prefix: an OpenVPN or OpenConnect connection, or a resolver at a private address asked through a tunnel.
func privateBehindTunnel(endpoints []map[string]any, dns map[string]any) bool {
	for _, e := range endpoints {
		if e["type"] == "openvpn" || e["type"] == "openconnect" {
			return true
		}
	}
	servers, _ := dns["servers"].([]map[string]any)
	for _, s := range servers {
		addr, _ := s["server"].(string)
		if a, err := netip.ParseAddr(strings.TrimSpace(addr)); err == nil && a.IsPrivate() && s["detour"] != nil {
			return true
		}
	}
	return false
}

// routedPrefixes are the prefixes the profile sends anywhere but the ordinary exit, and the addresses its
// FakeIP servers hand out: those mean something only inside the core.
func routedPrefixes(route, dns map[string]any, files []RuleSetFile) []netip.Prefix {
	var out []netip.Prefix
	add := func(c string) {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil {
			out = append(out, p)
		} else if a, err := netip.ParseAddr(strings.TrimSpace(c)); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	sent := map[string]bool{} // sets a rule sends elsewhere
	var walk func(rules any)
	walk = func(rules any) {
		list, _ := rules.([]map[string]any)
		for _, r := range list {
			if r["outbound"] == model.OutboundDirect {
				continue
			}
			for _, c := range strs(r["ip_cidr"]) {
				add(c)
			}
			for _, t := range strs(r["rule_set"]) {
				sent[t] = true
			}
			walk(r["rules"])
		}
	}
	walk(route["rules"])
	sets, _ := route["rule_set"].([]map[string]any)
	for _, s := range sets {
		if tag, _ := s["tag"].(string); sent[tag] {
			walk(s["rules"])
		}
	}
	for _, f := range files {
		var body struct {
			Rules []struct {
				IPCIDR []string `json:"ip_cidr"`
			} `json:"rules"`
		}
		if !sent[f.Tag] || json.Unmarshal(f.Content, &body) != nil {
			continue
		}
		for _, r := range body.Rules {
			for _, c := range r.IPCIDR {
				add(c)
			}
		}
	}
	servers, _ := dns["servers"].([]map[string]any)
	for _, s := range servers {
		for _, k := range []string{"inet4_range", "inet6_range"} {
			if c, _ := s[k].(string); c != "" {
				add(c)
			}
		}
	}
	return out
}

func strs(v any) []string { s, _ := v.([]string); return s }

// keepRouterDNS keeps port 53 out of the TUN. A private network the profile routes stays in it.
func keepRouterDNS(tun, route, dns map[string]any, endpoints []map[string]any, files []RuleSetFile, opts Options, blockDefault bool) {
	uids, _ := tun["exclude_uid"].([]int)
	tun["exclude_uid"] = append(uids, dnsmasqUID)
	if final, _ := route["final"].(string); blockDefault || final != model.OutboundDirect {
		if modernCore(opts.CoreVersion) {
			tun["dns_mode"] = "disabled"
		}
		return
	}
	cut := append(tunPrefixes(tun), routedPrefixes(route, dns, files)...)
	ex, _ := tun["route_exclude_address"].([]string)
	var out []netip.Prefix
	office := privateBehindTunnel(endpoints, dns)
	for _, r := range privateRanges {
		if !office || r.Addr().IsLinkLocalUnicast() {
			out = append(out, prefixWithout(r, cut)...)
		}
	}
	for _, a := range opts.RouterAddrs {
		if a.IsPrivate() && !slices.ContainsFunc(out, func(p netip.Prefix) bool { return p.Contains(a) }) {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, p := range out {
		ex = append(ex, p.String())
	}
	tun["route_exclude_address"] = ex
}

// prefixWithout is p less every prefix of cut, as the fewest prefixes.
func prefixWithout(p netip.Prefix, cut []netip.Prefix) []netip.Prefix {
	touched := false
	for _, c := range cut {
		c = c.Masked()
		if c.Overlaps(p) {
			if c.Bits() <= p.Bits() {
				return nil
			}
			touched = true
		}
	}
	if !touched {
		return []netip.Prefix{p}
	}
	low := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	bytes := p.Addr().AsSlice()
	bytes[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	high, _ := netip.AddrFromSlice(bytes)
	return append(prefixWithout(low, cut), prefixWithout(netip.PrefixFrom(high, p.Bits()+1), cut)...)
}
