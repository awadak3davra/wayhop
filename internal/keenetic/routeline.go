package keenetic

import (
	"net/netip"
	"strings"
)

// CanonicalRouteLine spells an IPv4 host route the way WayHop writes it. KeeneticOS 5.x prints a /32
// without the mask (`ip route 203.0.113.1 Wireguard20 auto`, seen on a KN-3812), while WayHop writes,
// and the router prints every other route, with it (`ip route 203.0.113.1 255.255.255.255 Wireguard20
// auto`): one route, two spellings. A route line whose destination is an IPv4 address and whose next
// token is not a netmask gets 255.255.255.255 put back after the destination, so a comparison of a
// written line or identity with the running config sees one form. The form WayHop writes comes back
// unchanged, as does every other line; whitespace is normalized. Use it only to compare, never to
// produce a command. Pure.
func CanonicalRouteLine(line string) string {
	f := strings.Fields(line)
	if len(f) < 4 || f[0] != "ip" || f[1] != "route" {
		return strings.Join(f, " ")
	}
	if dst, err := netip.ParseAddr(f[2]); err != nil || !dst.Is4() || ipv4Netmask(f[3]) {
		return strings.Join(f, " ")
	}
	out := make([]string, 0, len(f)+1)
	out = append(out, f[:3]...)
	out = append(out, "255.255.255.255")
	out = append(out, f[3:]...)
	return strings.Join(out, " ")
}

// ipv4Netmask reports whether s is a dotted IPv4 netmask: ones, then zeros (0.0.0.0 included).
func ipv4Netmask(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return false
	}
	b := a.As4()
	inverted := ^(uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]))
	return inverted&(inverted+1) == 0
}
