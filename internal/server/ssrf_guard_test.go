package server

import (
	"net"
	"strings"
	"testing"
)

// TestBlockInternalDial pins the subscription-fetch SSRF guard's exact behaviour:
// it must REJECT a dial to any loopback / private / link-local / unspecified address
// (so a user-supplied subscription URL can't be turned into a request-forgery sink
// reaching the router's own Clash API, other LAN hosts, or cloud metadata), and ALLOW
// public addresses. The dial-time check runs on the already-resolved IP, so it also
// covers redirects + DNS-rebinding — a regression here is a real SSRF hole.
func TestBlockInternalDial(t *testing.T) {
	withLocalAddrs(t) // the classes alone: nothing of the host this test runs on
	reject := []struct{ name, addr string }{
		{"loopback v4", "127.0.0.1:80"},
		{"loopback v6", "[::1]:80"},
		{"private 10/8", "10.0.0.5:443"},
		{"private 192.168/16", "192.168.50.1:80"},
		{"private 172.16/12", "172.16.5.9:80"},
		{"cloud-metadata (link-local v4)", "169.254.169.254:80"}, // AWS/GCP IMDS — the classic SSRF target
		{"link-local v6", "[fe80::1]:80"},
		{"ULA private v6", "[fc00::1]:80"},
		{"unspecified v4", "0.0.0.0:80"},
		{"unspecified v6", "[::]:80"},
		{"cgnat 100.64/10 low", "100.64.0.1:80"},           // RFC6598 carrier-grade NAT shared range
		{"cgnat 100.64/10 mid", "100.96.5.9:443"},          // inside 100.64.0.0/10
		{"cgnat 100.64/10 high", "100.127.255.254:80"},     // top of the /10
		{"cgnat ipv4-mapped-v6", "[::ffff:100.64.0.1]:80"}, // same CGNAT addr in mapped form
	}
	for _, c := range reject {
		if err := blockInternalDial("tcp", c.addr, nil); err == nil {
			t.Errorf("%s (%s): SSRF guard must REJECT, got nil", c.name, c.addr)
		}
	}

	allow := []struct{ name, addr string }{
		{"public v4", "8.8.8.8:443"},
		{"public v6 (Cloudflare)", "[2606:4700:4700::1111]:443"},
		{"public just below cgnat (100.63)", "100.63.255.255:80"}, // boundary: outside 100.64.0.0/10
		{"public just above cgnat (100.128)", "100.128.0.0:80"},   // boundary: outside 100.64.0.0/10
	}
	for _, c := range allow {
		if err := blockInternalDial("tcp", c.addr, nil); err != nil {
			t.Errorf("%s (%s): guard must ALLOW a public address, got %v", c.name, c.addr, err)
		}
	}

	// Malformed inputs must error (fail CLOSED), never pass through or panic.
	for _, bad := range []string{"not-an-ip:80", "no-port-here"} {
		if err := blockInternalDial("tcp", bad, nil); err == nil {
			t.Errorf("malformed addr %q: expected an error (fail closed), got nil", bad)
		}
	}
}

// SEC-04: the router's own public addresses (its WAN address, a global IPv6 on an interface) pass the
// internal-range predicate, but a connection to them never crosses the WAN firewall, so a feed that
// redirects there would reach the panel, LuCI or NDM.
func TestBlockInternalDialRefusesTheRoutersOwnAddresses(t *testing.T) {
	withLocalAddrs(t, "203.0.113.7", "2001:db8:7::1")
	for _, addr := range []string{"203.0.113.7:8088", "[::ffff:203.0.113.7]:80", "[2001:db8:7::1]:443"} {
		if err := blockInternalDial("tcp", addr, nil); err == nil {
			t.Errorf("%s is this router's own address: the guard must refuse it", addr)
		}
	}
	for _, addr := range []string{"203.0.113.8:443", "[2001:db8:7::2]:443"} {
		if err := blockInternalDial("tcp", addr, nil); err != nil {
			t.Errorf("%s is not a local address: got %v", addr, err)
		}
	}
}

// A LAN on the provider's delegated IPv6 prefix, or on public IPv4 space, has devices on global
// addresses. The class predicate passes them and they are not the router's own, yet the router
// reaches them from inside, past the WAN firewall: a feed or subscription that redirects to one
// would make the router request a LAN device's page for it. Every refusal carries the text the
// panel translates.
func TestBlockInternalDialRefusesNetworksTheRouterIsOn(t *testing.T) {
	withLocalAddrs(t, "2001:db8:1::1", "198.51.100.1")
	withLocalNets(t, "2001:db8:1::/64", "198.51.100.0/24")
	for _, addr := range []string{
		"[2001:db8:1:0:211:22ff:fe33:4455]:80", // a LAN device's SLAAC address
		"198.51.100.77:8080",                   // a LAN device on public IPv4 space
		"[::ffff:198.51.100.77]:80",            // the same, IPv4-mapped
		"198.51.100.1:8088",                    // the router itself
	} {
		err := blockInternalDial("tcp", addr, nil)
		if err == nil {
			t.Errorf("%s is on a network this router is attached to: the guard must refuse it", addr)
		} else if !strings.Contains(err.Error(), "refusing to fetch from internal address") {
			t.Errorf("%s: the refusal %q is not the text the panel translates", addr, err)
		}
	}
	for _, addr := range []string{"[2001:db8:2::1]:443", "198.51.101.1:443", "[2606:4700:4700::1111]:443"} {
		if err := blockInternalDial("tcp", addr, nil); err != nil {
			t.Errorf("%s is on no network of this router: got %v", addr, err)
		}
	}
}

// Which interface addresses name a network with neighbours on it.
func TestAttachedNets(t *testing.T) {
	cidr := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return &net.IPNet{IP: ip, Mask: n.Mask}
	}
	got := attachedNets([]net.Addr{
		cidr("192.168.50.7/24"),                    // kept, as its network
		cidr("2001:db8:1::1/64"),                   // kept
		cidr("203.0.113.7/32"),                     // a host address: no neighbours
		cidr("2001:db8:9::1/128"),                  // the same
		cidr("10.0.0.1/0"),                         // a mask that names the whole internet
		cidr("200:1234::1/7"),                      // an overlay's whole space
		&net.IPAddr{IP: net.IPv4(198, 51, 100, 1)}, // no mask at all
	})
	var names []string
	for _, n := range got {
		names = append(names, n.String())
	}
	if want := "192.168.50.0/24 2001:db8:1::/64"; strings.Join(names, " ") != want {
		t.Fatalf("attached networks %v, want %s", names, want)
	}
}
