package server

import (
	"bytes"
	"fmt"
	"net"
	"path/filepath"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// The addresses the home's devices ask the router at: every private one of its bridges, IPv6 too, and
// neither a tunnel's nor the provider's.
func TestRouterResolverAddrs(t *testing.T) {
	ip := net.ParseIP
	got := routerResolverAddrs([]panelIface{
		{name: "lo", up: true, loopback: true, addrs: []net.IP{ip("127.0.0.1")}},
		{name: "eth1", up: true, addrs: []net.IP{ip("10.99.0.7")}},
		{name: "awg0", up: true, addrs: []net.IP{ip("10.9.0.2")}},
		{name: "br-lan", up: true, addrs: []net.IP{ip("192.168.77.1"), ip("2001:db8::1"), ip("fd12:3456::1"), ip("fe80::1")}},
		{name: "br-guest", up: true, addrs: []net.IP{ip("172.20.3.1")}},
	})
	if s := fmt.Sprint(got); s != "[172.20.3.1 192.168.77.1 fd12:3456::1]" {
		t.Errorf("router's addresses: %s", s)
	}
}

// An office behind a proxy uses the very range the home uses: devices still ask the router, not the core.
func TestMaterializeLeavesTheRoutersAddressOutOfTheTUN(t *testing.T) {
	old := systemPanelIfaces
	defer func() { systemPanelIfaces = old }()
	systemPanelIfaces = func() []panelIface {
		return []panelIface{{name: "br-lan", up: true, addrs: []net.IP{net.ParseIP("192.168.77.1")}}}
	}
	desired := DesiredSnapshot{Profile: coreVersionProfile()}
	desired.Profile.RoutingLists = []model.RoutingList{{ID: "office", Name: "office", Enabled: true, Outbound: "p", Manual: []string{"192.168.0.0/16"}}}
	desired.Config.RoutingMode = "tun"
	desired.Config.Ports.Mixed = 7890
	desired.Config.SingBox.Config = filepath.Join(t.TempDir(), "singbox.json")
	m, _, err := materialize(materializeInput{desired: desired,
		host: ExecutionHostFactsV1{Host: HostSnapshotV1{Platform: string(platform.OpenWrt)}}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(m.Core.Config, []byte(`"192.168.77.1/32"`)) || bytes.Contains(m.Core.Config, []byte("dns_mode")) {
		t.Errorf("core config: %s", m.Core.Config)
	}
}
