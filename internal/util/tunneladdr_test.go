package util

import (
	"net/netip"
	"testing"
)

func TestTunnelAddr(t *testing.T) {
	attached := []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("2001:db8:7::/64")}
	for in, want := range map[string]string{
		// what configs carry
		"10.8.0.2/24": "10.8.0.2/24", "10.8.0.2/32": "10.8.0.2/32", "10.8.0.2": "10.8.0.2", "172.16.0.2/32": "172.16.0.2/32",
		"fd00::2/64": "fd00::2/64", "2001:db8::2/128": "2001:db8::2/128", "100.64.3.2/10": "100.64.3.2/10",
		// a route to addresses that are not the tunnel's
		"1.1.1.1/1": "1.1.1.1/32", "198.51.100.1/1": "198.51.100.1/32", "10.8.0.2/0": "10.8.0.2/32", "10.8.0.2/7": "10.8.0.2/32",
		"198.51.100.9/24": "198.51.100.9/32", "2001:db8::2/3": "2001:db8::2/128", "::ffff:10.8.0.2/96": "::ffff:10.8.0.2/128", "fd00::2/6": "fd00::2/128",
		// the router's own networks
		"10.77.0.200/25": "10.77.0.200/32", "10.77.0.9/24": "10.77.0.9/32", "10.77.0.9/8": "10.77.0.9/32", "2001:db8:7::9/65": "2001:db8:7::9/128",
		"nonsense": "nonsense", "10.8.0.2/33": "10.8.0.2/33", "": "",
	} {
		if got := TunnelAddr(in, attached); got != want {
			t.Errorf("TunnelAddr(%q) = %q, want %q", in, got, want)
		}
	}
	if got := TunnelAddr("10.77.0.9/24", nil); got != "10.77.0.9/24" {
		t.Errorf("no networks given: %q", got)
	}
}
