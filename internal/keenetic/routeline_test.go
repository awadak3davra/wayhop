package keenetic

import "testing"

func TestCanonicalRouteLineFoldsTheMasklessHostRoute(t *testing.T) {
	cases := map[string]string{
		// KeeneticOS 5.x (KN-3812) prints a /32 without its mask.
		"ip route 203.0.113.1 Wireguard20 auto":    "ip route 203.0.113.1 255.255.255.255 Wireguard20 auto",
		"ip route 198.51.100.7 ISP !wr_bypass":     "ip route 198.51.100.7 255.255.255.255 ISP !wr_bypass",
		"ip route 198.51.100.7 ISP":                "ip route 198.51.100.7 255.255.255.255 ISP",
		"ip route 198.51.100.7 192.168.50.1 auto":  "ip route 198.51.100.7 255.255.255.255 192.168.50.1 auto",
		"  ip route   203.0.113.1   Wireguard20  ": "ip route 203.0.113.1 255.255.255.255 Wireguard20",
		// The form WayHop writes, and every other route, stays as it is.
		"ip route 203.0.113.1 255.255.255.255 Wireguard20 auto": "ip route 203.0.113.1 255.255.255.255 Wireguard20 auto",
		"ip route 192.0.2.0 255.255.255.0 ISP !smoke":           "ip route 192.0.2.0 255.255.255.0 ISP !smoke",
		"ip route 0.0.0.0 0.0.0.0 ISP":                          "ip route 0.0.0.0 0.0.0.0 ISP",
		"ip route 10.0.0.0 255.0.0.0 192.168.50.1":              "ip route 10.0.0.0 255.0.0.0 192.168.50.1",
		"ipv6 route 2001:db8::/32 Wireguard10 auto":             "ipv6 route 2001:db8::/32 Wireguard10 auto",
		"ip route default ISP":                                  "ip route default ISP",
		"ip global 100":                                         "ip global 100",
		"interface Wireguard10":                                 "interface Wireguard10",
	}
	for in, want := range cases {
		if got := CanonicalRouteLine(in); got != want {
			t.Errorf("CanonicalRouteLine(%q) = %q, want %q", in, got, want)
		}
	}
}
