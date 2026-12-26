package util

import "net/netip"

// tunnelNets are the ranges a VPN gives its clients addresses from.
var tunnelNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

// TunnelAddr is a tunnel's own address as it is put on the interface. An address with a prefix brings
// a route to that whole prefix, which no list, rule or kill switch decides about, and the prefix is
// the word of whoever wrote the config: "1.1.1.1/1" and "198.51.100.1/1" took every destination no list
// names into the tunnel. So only a private prefix keeps its length, and only while it does not
// overlap a network in attached (the router's others), where the more specific of the two routes
// would win; any other address goes on alone. What is not a prefix is returned as it is.
func TunnelAddr(a string, attached []netip.Prefix) string {
	p, err := netip.ParsePrefix(a)
	if err != nil || p.IsSingleIP() {
		return a
	}
	alone := netip.PrefixFrom(p.Addr(), p.Addr().BitLen()).String()
	for _, n := range attached {
		if n.Overlaps(p) {
			return alone
		}
	}
	for _, n := range tunnelNets {
		if n.Contains(p.Addr()) && p.Bits() >= n.Bits() {
			return a
		}
	}
	return alone
}
