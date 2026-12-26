package pbr

import (
	"reflect"
	"strings"
	"testing"
)

// fw4Listing is `nft -s -t list table inet fw4` of OpenWrt 25.12 with a LAN, a guest network that may use the
// internet but not the router, an IoT network with no way out and a tunnel zone, cut to what is read.
const fw4Listing = `table inet fw4 {
	set kids {
		type ether_addr
		elements = { 02:00:00:00:00:01 }
	}

	chain input {
		type filter hook input priority filter; policy drop;
		iifname "whtun0" counter accept comment "!sing-box: Accept traffic from tun"
		iif "lo" accept comment "!fw4: Accept traffic from loopback"
		ct state vmap { established : accept, related : accept } comment "!fw4: Handle inbound flows"
		iifname "br-lan" jump input_lan comment "!fw4: Handle lan IPv4/IPv6 input traffic"
		iifname "br-guest" jump input_guest comment "!fw4: Handle guest IPv4/IPv6 input traffic"
		jump handle_reject
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
		iifname "whtun0" counter accept comment "!sing-box: Accept traffic from tun"
		oifname "whtun0" counter accept comment "!sing-box: Accept traffic from tun"
		ct state vmap { established : accept, related : accept } comment "!fw4: Handle forwarded flows"
		tcp dport 25 counter packets 3 bytes 180 jump reject_to_wan comment "!fw4: No mail"
		iifname "br-lan" jump forward_lan comment "!fw4: Handle lan IPv4/IPv6 forward traffic"
		iifname { "eth1", "eth2" } jump forward_wan comment "!fw4: Handle wan IPv4/IPv6 forward traffic"
		iifname "nwg0" jump forward_vpn comment "!fw4: Handle vpn IPv4/IPv6 forward traffic"
		iifname "br-guest" jump forward_guest comment "!fw4: Handle guest IPv4/IPv6 forward traffic"
		iifname { "br-iot", "br-cam" } jump forward_iot comment "!fw4: Handle iot IPv4/IPv6 forward traffic"
		jump handle_reject
	}

	chain input_lan {
		jump accept_from_lan
	}

	chain forward_lan {
LANRULES		jump accept_to_wan comment "!fw4: Accept lan to wan forwarding"
		jump accept_to_vpn comment "!fw4: Accept lan to vpn forwarding"
		jump accept_to_lan
	}

	chain input_wan {
		jump reject_from_wan
	}

	chain forward_wan {
		meta l4proto esp counter jump accept_to_lan comment "!fw4: Allow-IPSec-ESP"
		jump drop_to_wan
	}

	chain input_vpn {
		jump reject_from_vpn
	}

	chain forward_vpn {
		jump reject_to_vpn
	}

	chain input_guest {
		udp dport 53 counter accept comment "!fw4: Guest-DNS"
		jump reject_from_guest
	}

	chain forward_guest {
		jump accept_to_wan comment "!fw4: Accept guest to wan forwarding"
		jump reject_to_guest
	}

	chain input_iot {
		jump reject_from_iot
	}

	chain forward_iot {
		udp dport 123 counter jump accept_to_wan comment "!fw4: IoT time"
		jump reject_to_iot
	}
}
`

func keepOf(t *testing.T, listing string) FirewallKeep {
	t.Helper()
	return KeepFirewall(listing, map[string]bool{"wan": true}, 0x2024, 0xff0000, []uint32{0x20000})
}

// chainOf cuts one chain's lines out of a program.
func chainOf(program, name string) []string {
	_, rest, ok := strings.Cut(program, "\tchain "+name+" {\n")
	if !ok {
		return nil
	}
	body, _, _ := strings.Cut(rest, "\t}\n")
	var out []string
	for _, ln := range strings.Split(strings.TrimRight(body, "\n"), "\n") {
		out = append(out, strings.TrimSpace(ln))
	}
	return out
}

// TestKeepFirewallCopiesTheBlocks: what the firewall refuses on its way to the provider is refused with the
// proxy core running too, exceptions and hours included, and nothing else is taken from the core.
func TestKeepFirewallCopiesTheBlocks(t *testing.T) {
	k := keepOf(t, strings.Replace(fw4Listing, "LANRULES", `		ip saddr 192.0.2.7 tcp dport 443 counter jump accept_to_wan comment "!fw4: Homework"
		ether saddr 02:00:00:00:00:01 meta hour "21:00"-"07:00" log prefix "kid drop: " counter jump reject_to_wan comment "!fw4: Kid at night, jump accept"
		meta l4proto tcp ip saddr 192.0.2.8 counter jump drop_to_wan comment "!fw4: Printer"
		meta l4proto udp ip saddr 192.0.2.8 counter jump drop_to_wan comment "!fw4: Printer"
		ip saddr 192.0.2.9 counter jump reject_to_vpn comment "!fw4: Not by the tunnel"
		ether saddr @kids counter jump reject_to_wan comment "!fw4: By set"
		meta l4proto icmp counter jump handle_reject comment "!fw4: No ping"
`, 1))
	want := []string{
		"meta l4proto { tcp, udp } th dport 53 return",
		"ip saddr 192.0.2.7 tcp dport 443 return",
		`ether saddr 02:00:00:00:00:01 meta hour "21:00"-"07:00" ct mark set 0x00002024 return`,
		"meta l4proto tcp ip saddr 192.0.2.8 ct mark set 0x00002024 return",
		"meta l4proto udp ip saddr 192.0.2.8 ct mark set 0x00002024 return",
		"meta l4proto icmp ct mark set 0x00002024 return",
	}
	if got := chainOf(k.Program, "wz_lan"); !reflect.DeepEqual(got, want) {
		t.Errorf("the LAN's rules:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// A network with no way out keeps its one exception and loses the rest.
	if got := chainOf(k.Program, "wz_iot"); !reflect.DeepEqual(got, []string{"udp dport 123 return", "ct mark set 0x00002024"}) {
		t.Errorf("the IoT network: %q", got)
	}
	if got := chainOf(k.Program, "wf_prerouting"); !reflect.DeepEqual(got, []string{
		"type filter hook prerouting priority dstnat - 2; policy accept;",
		"ct state != new return",
		"fib daddr type local return",
		"meta mark & 0x00ff0000 == 0x00020000 return",
		"tcp dport 25 ct mark set 0x00002024 return",
		`iifname "br-lan" jump wz_lan`,
		`iifname "nwg0" jump wz_vpn`,
		`iifname { "br-iot", "br-cam" } jump wz_iot`,
	}) {
		t.Errorf("the hook:\n%s", strings.Join(got, "\n"))
	}
	if strings.Contains(k.Program, "wz_guest") || strings.Contains(k.Program, "wz_wan") || strings.Contains(k.Program, "@kids") {
		t.Errorf("a network that may leave, the provider's side or a set of the firewall's got in:\n%s", k.Program)
	}
	if want := []string{"No mail", "Kid at night, jump accept", "Printer", "No ping"}; !reflect.DeepEqual(k.Blocks, want) {
		t.Errorf("blocks %q, want %q", k.Blocks, want)
	}
	if !reflect.DeepEqual(k.Uncopied, []string{"By set"}) || !reflect.DeepEqual(k.Zones, []string{"vpn", "iot"}) || k.Unforwarded != nil {
		t.Errorf("uncopied %q, zones %q, unforwarded %q", k.Uncopied, k.Zones, k.Unforwarded)
	}
	// The networks alone, for an nft that refuses a copied rule.
	if strings.Contains(k.ZonesOnly, "wz_lan") || !strings.Contains(k.ZonesOnly, `iifname "nwg0" jump wz_vpn`) {
		t.Errorf("the networks alone:\n%s", k.ZonesOnly)
	}
	// TCP the core takes over arrives in the input chain: open where the router itself is closed.
	if want := []string{"input_guest", "input_iot"}; !reflect.DeepEqual(k.Open, want) {
		t.Errorf("open %q, want %q", k.Open, want)
	}
}

// TestKeepFirewallLeavesATrustedNetworkAlone: taking the LAN's forwarding to wan away is how people stay off
// the provider when a tunnel is down; an update must not cut such a home off.
func TestKeepFirewallLeavesATrustedNetworkAlone(t *testing.T) {
	plain := strings.Replace(fw4Listing, "LANRULES", "", 1)
	for name, listing := range map[string]string{
		"no forwarding": strings.Replace(plain, "\t\tjump accept_to_wan comment \"!fw4: Accept lan to wan forwarding\"\n", "", 1),
		"a rule for the whole network": strings.Replace(fw4Listing, "LANRULES",
			"\t\tmeta l4proto { tcp, udp } counter jump reject_to_wan comment \"!fw4: Only by the tunnel\"\n", 1),
	} {
		k := keepOf(t, listing)
		if !reflect.DeepEqual(k.Unforwarded, []string{"lan"}) || strings.Contains(k.Program, "wz_lan") {
			t.Errorf("%s: unforwarded %q\n%s", name, k.Unforwarded, k.Program)
		}
	}
	// An untrusted network forwarded to a tunnel only stays with the core too, and its TCP gets in.
	k := keepOf(t, strings.Replace(plain, "\t\tjump accept_to_wan comment \"!fw4: Accept guest to wan forwarding\"\n",
		"\t\tjump accept_to_vpn comment \"!fw4: Accept guest to vpn forwarding\"\n", 1))
	if !reflect.DeepEqual(k.Unforwarded, []string{"guest"}) || strings.Contains(k.Program, "wz_guest") || k.Open[0] != "input_guest" {
		t.Errorf("guest by the tunnel: unforwarded %q, open %q\n%s", k.Unforwarded, k.Open, k.Program)
	}
	// IPv4 alone allowed: IPv6 of an untrusted network stays with the firewall.
	k = keepOf(t, strings.Replace(plain, "\t\tjump accept_to_wan comment \"!fw4: Accept guest to wan forwarding\"\n",
		"\t\tmeta nfproto ipv4 jump accept_to_wan comment \"!fw4: Accept guest to wan forwarding\"\n", 1))
	if got := chainOf(k.Program, "wz_guest"); !reflect.DeepEqual(got, []string{"meta nfproto ipv4 return", "ct mark set 0x00002024"}) {
		t.Errorf("guest with IPv4 alone: %q", got)
	}
}

// TestKeepFirewallNothingToKeep: no fw4, or a home where everything may leave.
func TestKeepFirewallNothingToKeep(t *testing.T) {
	if k := keepOf(t, ""); !reflect.DeepEqual(k, FirewallKeep{}) {
		t.Errorf("no firewall: %+v", k)
	}
	k := keepOf(t, "table inet fw4 {\n\tchain input_lan {\n\t\tjump accept_from_lan\n\t}\n\tchain forward {\n\t\tiifname \"br-lan\" jump forward_lan\n\t}\n"+
		"\tchain forward_lan {\n\t\tjump accept_to_wan\n\t\tjump accept_to_lan\n\t}\n}\n")
	if k.Program != "" || k.Open != nil || k.Unforwarded != nil {
		t.Errorf("an open home: %+v", k)
	}
}

// TestFirewallOpenRule: the accept rule is added once, and taken away by its handle, WayHop's alone.
func TestFirewallOpenRule(t *testing.T) {
	k := FirewallKeep{Open: []string{"input_guest", "input_iot"}, Opened: []string{"input_iot"}}
	rule := `meta l4proto tcp ct status dnat counter accept comment "!wayhop: TCP the proxy core takes over"`
	if got, want := k.RenderFirewallOpen(), "insert rule inet fw4 input_guest "+rule+"\n"; got != want {
		t.Errorf("open: %q, want %q", got, want)
	}
	listing := strings.Replace(fw4Listing, "\tchain input_guest {\n", "\tchain input_guest {\n\t\t"+rule+"\n", 1)
	if k := keepOf(t, listing); !reflect.DeepEqual(k.Opened, []string{"input_guest"}) {
		t.Errorf("opened %q", k.Opened)
	}
	handles := "table inet fw4 { # handle 7\n\tchain input_guest { # handle 12\n\t\t" + rule + " # handle 91\n\t\tudp dport 53 accept comment \"!fw4: Guest-DNS\" # handle 13\n\t}\n" +
		"\tchain input_iot { # handle 14\n\t\t" + rule + " # handle 92\n\t}\n}\n"
	if got := RenderFirewallClose(handles, []string{"input_iot"}); got != "delete rule inet fw4 input_guest handle 91\n" {
		t.Errorf("close: %q", got)
	}
}
