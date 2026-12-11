package keenetic

import (
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
)

const carrierTestKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func carrierTarget() CarrierTarget {
	return CarrierTarget{Tunnel: "Wireguard20", PeerKey: carrierTestKey, Server: "203.0.113.10"}
}

func TestCarryViaCommands(t *testing.T) {
	got, err := CarryViaCommands(carrierTarget(), "Wireguard0", "Wireguard1")
	if err != nil {
		t.Fatal(err)
	}
	// The new route goes in before the old one goes: a run cut short leaves a route, never none.
	want := []string{
		"ip route 203.0.113.10 255.255.255.255 Wireguard1 auto",
		"no ip route 203.0.113.10 255.255.255.255 Wireguard0",
		"interface Wireguard20 wireguard peer " + carrierTestKey + " connect via Wireguard1",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Behind a kill switch the route has no `auto`: NDM keeps it while the carrier is down.
	ks := carrierTarget()
	ks.NoAuto = true
	if got, err := CarryViaCommands(ks, "", "Wireguard1"); err != nil || got[0] != "ip route 203.0.113.10 255.255.255.255 Wireguard1" {
		t.Fatalf("no auto: %v %v", got, err)
	}
	// Route-only realignment and removal.
	if got, err := CarrierRouteCommands(carrierTarget(), "Wireguard1", "Wireguard0"); err != nil || len(got) != 2 ||
		got[1] != "no ip route 203.0.113.10 255.255.255.255 Wireguard1" {
		t.Fatalf("realign: %v %v", got, err)
	}
	if got, err := CarrierRouteRemoval(carrierTarget(), "Wireguard1"); err != nil || got != "no ip route 203.0.113.10 255.255.255.255 Wireguard1" {
		t.Fatalf("removal: %q %v", got, err)
	}
	// No previous route, or the same one: nothing removed, the route is (re)stated with the peer.
	for _, old := range []string{"", "Wireguard1"} {
		got, err := CarryViaCommands(carrierTarget(), old, "Wireguard1")
		if err != nil || len(got) != 2 || strings.HasPrefix(got[0], "no ") {
			t.Fatalf("old=%q: %v %v", old, got, err)
		}
	}
}

func TestCarryDirectCommands(t *testing.T) {
	got, err := CarryDirectCommands(carrierTarget(), "Wireguard0")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"no ip route 203.0.113.10 255.255.255.255 Wireguard0",
		"interface Wireguard20 wireguard peer " + carrierTestKey + " connect",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
	got, err = CarryDirectCommands(carrierTarget(), "")
	if err != nil || len(got) != 1 {
		t.Fatalf("direct with no route: %v %v", got, err)
	}
}

// Every interpolated value is checked: nothing can smuggle a second command or a wrong target.
func TestCarrierCommandsRefuseBadInput(t *testing.T) {
	bad := []struct {
		name string
		t    CarrierTarget
		old  string
		via  string
	}{
		{"tunnel injection", CarrierTarget{Tunnel: "Wireguard20\nsystem reboot", PeerKey: carrierTestKey, Server: "198.51.100.4"}, "", "Wireguard0"},
		{"no key", CarrierTarget{Tunnel: "Wireguard20", Server: "198.51.100.4"}, "", "Wireguard0"},
		{"key with space", CarrierTarget{Tunnel: "Wireguard20", PeerKey: "abc def", Server: "198.51.100.4"}, "", "Wireguard0"},
		{"hostname server", CarrierTarget{Tunnel: "Wireguard20", PeerKey: carrierTestKey, Server: "ca.example"}, "", "Wireguard0"},
		{"v6 server", CarrierTarget{Tunnel: "Wireguard20", PeerKey: carrierTestKey, Server: "2001:db8::1"}, "", "Wireguard0"},
		{"via injection", carrierTarget(), "", "Wireguard0 auto\nno interface Wireguard20"},
		{"via self", carrierTarget(), "", "Wireguard20"},
		{"old injection", carrierTarget(), "Wireguard0;x", "Wireguard1"},
	}
	for _, c := range bad {
		if got, err := CarryViaCommands(c.t, c.old, c.via); err == nil {
			t.Errorf("%s: accepted %q", c.name, got)
		}
	}
	if _, err := CarryDirectCommands(carrierTarget(), "bad name"); err == nil {
		t.Error("direct: bad old route accepted")
	}
}

const carrierRunning = `interface Wireguard0
    description RU1
    wireguard peer AAAAkey= !RU
        endpoint 198.51.100.5:51820
        connect
    !
!
interface Wireguard20
    description "CA house"
    ip address 10.0.0.5 255.255.255.0
    wireguard peer ` + carrierTestKey + ` !CA
        endpoint 203.0.113.10:8443
        keepalive-interval 25
        allow-ips 0.0.0.0 0.0.0.0
        connect via Wireguard0
    !
    up
!
ip route 203.0.113.10 255.255.255.255 Wireguard0 auto
ip route 198.51.100.5 255.255.255.255 ISP !wr_bypass
`

func TestParseCarrierState(t *testing.T) {
	st := ParseCarrierState(carrierRunning, "Wireguard20", "203.0.113.10")
	want := CarrierState{PeerKey: carrierTestKey, Endpoint: "203.0.113.10", Port: "8443", Address: "10.0.0.5/24",
		Via: "Wireguard0", Known: true, RouteVia: "Wireguard0", RouteAuto: true}
	if st != want {
		t.Fatalf("got %+v want %+v", st, want)
	}
	// Behind a kill switch the route is written without auto, and that is what is read back.
	fixed := strings.Replace(carrierRunning, "Wireguard0 auto", "Wireguard0", 1)
	if st := ParseCarrierState(fixed, "Wireguard20", "203.0.113.10"); st.RouteVia != "Wireguard0" || st.RouteAuto {
		t.Fatalf("no auto: %+v", st)
	}
	direct := strings.Replace(carrierRunning, "connect via Wireguard0", "connect", 1)
	direct = strings.Replace(direct, "ip route 203.0.113.10 255.255.255.255 Wireguard0 auto\n", "", 1)
	st = ParseCarrierState(direct, "Wireguard20", "203.0.113.10")
	if !st.Known || st.Via != "" || st.RouteVia != "" {
		t.Fatalf("direct: %+v", st)
	}
	// Another interface's block is never read.
	if st := ParseCarrierState(carrierRunning, "Wireguard2", "203.0.113.10"); st.Known || st.PeerKey != "" {
		t.Fatalf("absent tunnel read: %+v", st)
	}
	// The slash form of the host route is read too.
	slash := strings.Replace(carrierRunning, "203.0.113.10 255.255.255.255 Wireguard0", "203.0.113.10/32 Wireguard1", 1)
	if st := ParseCarrierState(slash, "Wireguard20", "203.0.113.10"); st.RouteVia != "Wireguard1" {
		t.Fatalf("slash route: %+v", st)
	}
}

func TestProbeAddress(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.5/24": "10.0.0.1", "10.0.0.1/24": "", "10.0.0.5/32": "",
		"10.0.0.5/31": "", "fd00::2/64": "", "junk": "", "172.16.4.9/16": "172.16.0.1"} {
		if got := ProbeAddress(in); got != want {
			t.Errorf("ProbeAddress(%q) = %q, want %q", in, got, want)
		}
	}
}

// A carried tunnel gets no anti-loop ISP route: its server is reached through the carrier, whose host
// route the underlay controller owns. Its carrier path keeps its own.
func TestCompileNoBypassForCarriedTunnel(t *testing.T) {
	wg := func(id, server string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard,
			Server: server, Port: 51820, Enabled: true,
			Params: map[string]any{"private_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", "peer_public_key": carrierTestKey, "local_address": []any{"10.0.0.5/24"}}}
	}
	ca, ru := wg("ca", "203.0.113.10"), wg("ru1", "198.51.100.5")
	ca.Carrier = &model.Carrier{Paths: []string{"ru1"}, Direct: true}
	p := &model.Profile{Endpoints: []model.Endpoint{ca, ru}}
	plan, err := Compile(p, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cmds := strings.Join(plan.Commands(), "\n")
	if strings.Contains(cmds, "ip route 203.0.113.10 ") {
		t.Errorf("carried tunnel got an ISP bypass:\n%s", cmds)
	}
	if !strings.Contains(cmds, "ip route 198.51.100.5 255.255.255.255 ISP") {
		t.Errorf("carrier path lost its bypass:\n%s", cmds)
	}
}

// The real KeeneticOS 5.x block (secrets removed): no `connect` line under the peer, a /32 tunnel
// address, single-host allow-ips, and a host route printed without a mask.
const carrierRunning5x = `interface Wireguard20
    description CA-house-AWG3.1
    security-level public
    ip address 10.0.1.2 255.255.255.255
    ip mtu 1160
    ip access-group _WEBADMIN_Wireguard20 in
    ip tcp adjust-mss pmtu
    wireguard asc 7 56 987 1 2 3 4 5 6
    wireguard peer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        endpoint 203.0.113.10:8443
        keepalive-interval 21
        allow-ips 10.0.0.1 255.255.255.255
        allow-ips 10.0.0.30 255.255.255.255
        allow-ips 0.0.0.0 0.0.0.0
    !
    up
!
ip route 203.0.113.10 Wireguard0 auto
`

func TestParseCarrierStateKeenetic5x(t *testing.T) {
	st := ParseCarrierState(carrierRunning5x, "Wireguard20", "203.0.113.10")
	want := CarrierState{PeerKey: carrierTestKey, Endpoint: "203.0.113.10", Port: "8443", Address: "10.0.1.2/32",
		MTU: 1160, PeerHost: "10.0.0.1", RouteVia: "Wireguard0", RouteAuto: true}
	if st != want {
		t.Fatalf("got %+v\nwant %+v", st, want)
	}
	if ProbeAddress(st.Address) != "" {
		t.Fatal("a /32 has no derived probe; the peer host is the default")
	}
	// The mask-less route is removed in the mask form the router accepts.
	cmds, err := CarryViaCommands(carrierTarget(), st.RouteVia, "Wireguard1")
	if err != nil || cmds[1] != "no ip route 203.0.113.10 255.255.255.255 Wireguard0" {
		t.Fatalf("removal %v %v", cmds, err)
	}
	// A mask-less route to another address is not read as this server's.
	other := strings.Replace(carrierRunning5x, "ip route 203.0.113.10 Wireguard0 auto", "ip route 203.0.113.11 Wireguard0 auto", 1)
	if st := ParseCarrierState(other, "Wireguard20", "203.0.113.10"); st.RouteVia != "" {
		t.Fatalf("foreign route read: %+v", st)
	}
}

func TestParseInterfaceVia(t *testing.T) {
	carried := "id: Wireguard20\nindex: 20\ninterface-name: Wireguard20\ntype: Wireguard\nlink: up\n" +
		"wireguard:\n    public-key: x\n    peer:\n        public-key: y\n        via: Wireguard0\n        last-handshake: 12\n"
	if via, ok := ParseInterfaceVia(carried); !ok || via != "Wireguard0" {
		t.Fatalf("carried: %q %v", via, ok)
	}
	if via, ok := ParseInterfaceVia(strings.Replace(carried, "via: Wireguard0", "via:Wireguard4", 1)); !ok || via != "Wireguard4" {
		t.Fatalf("no space: %q %v", via, ok)
	}
	direct := strings.Replace(carried, "        via: Wireguard0\n", "", 1)
	if via, ok := ParseInterfaceVia(direct); !ok || via != "" {
		t.Fatalf("direct: %q %v", via, ok)
	}
	for _, bad := range []string{"", "   ", "Command::Base error: no such interface"} {
		if _, ok := ParseInterfaceVia(bad); ok {
			t.Fatalf("%q read as a status", bad)
		}
	}
}

// Router test 1: `via:` names every tunnel's underlay. A WAN port there is the direct path; the
// peer block's own `link: running` does not hide the interface's `link: up`.
func TestParseInterfaceStatusRouter(t *testing.T) {
	out := "               id: Wireguard1\n            index: 1\n   interface-name: Wireguard1\n             type: Wireguard\n" +
		"             link: up\n        connected: yes\n            state: up\n" +
		"  remote-endpoint-address: 198.51.100.22\n              via: GigabitEthernet1\n" +
		"        wireguard: \n             peer: \n                   link: running\n                  state: established\n"
	st, ok := ParseInterfaceStatus(out)
	want := InterfaceStatus{Underlay: "GigabitEthernet1", Via: "", Link: "up", State: "up", RemoteEndpoint: "198.51.100.22", HandshakeAgo: -1}
	if !ok || st != want {
		t.Fatalf("got %+v want %+v", st, want)
	}
	if via, ok := ParseInterfaceVia(out); !ok || via != "" {
		t.Fatalf("WAN underlay read as a carrier: %q", via)
	}
	if st, _ := ParseInterfaceStatus(out + "           last-handshake: 17\n"); st.HandshakeAgo != 17 {
		t.Fatalf("handshake %d", st.HandshakeAgo)
	}
	carried := strings.Replace(out, "via: GigabitEthernet1", "via: Wireguard0", 1)
	if via, _ := ParseInterfaceVia(carried); via != "Wireguard0" {
		t.Fatalf("carrier: %q", via)
	}
	for _, wan := range []string{"PPPoE0", "UsbLte0", "GigabitEthernet0/Vlan2"} {
		if via, _ := ParseInterfaceVia(strings.Replace(out, "GigabitEthernet1", wan, 1)); via != "" {
			t.Fatalf("%s read as a carrier", wan)
		}
	}
	if IsTunnelInterface("Wireguard") || IsTunnelInterface("WireguardX") || !IsTunnelInterface("Wireguard20") {
		t.Fatal("IsTunnelInterface")
	}
}
