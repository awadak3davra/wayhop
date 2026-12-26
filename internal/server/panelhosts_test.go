package server

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPanelHostsWritesOnlyChangesAndRemoves(t *testing.T) {
	dir := t.TempDir()
	reloads := 0
	h := &panelHosts{dir: dir, reload: func() error { reloads++; return nil }}
	names := []string{"myhome.duckdns.org", "wayhop.lan"}
	addrs := []net.IP{net.ParseIP("10.77.0.1"), net.ParseIP("10.77.8.1")}

	if changed, err := h.sync(names, addrs); err != nil || !changed || reloads != 1 {
		t.Fatalf("first write: changed=%v err=%v reloads=%d", changed, err, reloads)
	}
	b, err := os.ReadFile(filepath.Join(dir, panelHostsFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10.77.0.1 myhome.duckdns.org wayhop.lan\n", "10.77.8.1 myhome.duckdns.org wayhop.lan\n"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("record %q lacks %q", b, want)
		}
	}
	// The same set again: no write, no SIGHUP (dnsmasq clears its cache on every one).
	if changed, err := h.sync(names, []net.IP{addrs[1], addrs[0]}); err != nil || changed || reloads != 1 {
		t.Fatalf("unchanged set: changed=%v err=%v reloads=%d", changed, err, reloads)
	}
	// Switched off: the record goes, and dnsmasq is told.
	if changed, err := h.sync(nil, addrs); err != nil || !changed || reloads != 2 {
		t.Fatalf("removal: changed=%v err=%v reloads=%d", changed, err, reloads)
	}
	if _, err := os.Stat(filepath.Join(dir, panelHostsFile)); !os.IsNotExist(err) {
		t.Fatalf("the record survived removal: %v", err)
	}
	// Not OpenWrt: no directory, nothing written, nothing told.
	none := &panelHosts{dir: filepath.Join(dir, "absent"), reload: func() error { reloads++; return nil }}
	if changed, err := none.sync(names, addrs); err != nil || changed || reloads != 2 {
		t.Fatalf("without the directory: changed=%v err=%v reloads=%d", changed, err, reloads)
	}
}

func TestPanelLANAddrsPrefersBridgesAndNeverTunnelsOrPublic(t *testing.T) {
	ip := func(s ...string) []net.IP {
		var out []net.IP
		for _, v := range s {
			out = append(out, net.ParseIP(v))
		}
		return out
	}
	ifaces := []panelIface{
		{name: "lo", up: true, loopback: true, addrs: ip("127.0.0.1")},
		{name: "br-lan", up: true, addrs: ip("10.77.0.1", "fd00:77::1")},
		{name: "br-guest", up: true, addrs: ip("10.77.8.1")},
		{name: "eth1", up: true, addrs: ip("198.51.100.20")},
		{name: "awg0", up: true, addrs: ip("10.66.0.2")},
		{name: "br-down", up: false, addrs: ip("10.77.9.1")},
	}
	got := panelLANAddrs(ifaces)
	if len(got) != 2 || got[0].String() != "10.77.0.1" || got[1].String() != "10.77.8.1" {
		t.Fatalf("bridges: %v", got)
	}
	// No bridge: any private address that is not a tunnel's.
	flat := []panelIface{
		{name: "lan1", up: true, addrs: ip("10.77.0.1")},
		{name: "wg0", up: true, addrs: ip("10.66.0.2")},
		{name: "wan", up: true, addrs: ip("198.51.100.20")},
	}
	if got := panelLANAddrs(flat); len(got) != 1 || got[0].String() != "10.77.0.1" {
		t.Fatalf("no bridge: %v", got)
	}
}

// The core's own TUN device and the provider's private address were taken for the home network where
// the LAN is no bridge, or while the bridge had no address: the panel's name, the public record and the
// core's DNS addresses led there.
func TestPanelLANAddrsIsNeverTheCoreOrTheProvider(t *testing.T) {
	at := func(s string) []net.IP { return []net.IP{net.ParseIP(s)} }
	core := panelIface{name: "whtun0", up: true, addrs: at("10.99.0.1")}
	named := panelIface{name: "office", up: true, p2p: true, addrs: at("10.66.0.2")}
	wan := panelIface{name: "eth1", up: true, uplink: true, addrs: at("10.200.0.7")}
	docker := panelIface{name: "br-0123456789ab", up: true, addrs: at("10.88.0.1")}
	lan := panelIface{name: "eth0", up: true, addrs: at("10.77.0.1")}
	bare := panelIface{name: "br-lan", up: true}
	for _, tc := range []struct {
		name, want string
		ifaces     []panelIface
	}{
		{"a LAN without a bridge", "[10.77.0.1]", []panelIface{core, named, wan, docker, lan}},
		{"a bridge without an address yet", "[]", []panelIface{core, named, wan, docker, bare}},
		{"one network for both", "[10.200.0.7]", []panelIface{core, named, wan, docker}},
		{"a bridge that leads to the provider too", "[10.77.0.1]", []panelIface{core, {name: "br-lan", up: true, uplink: true, addrs: at("10.77.0.1")}}},
	} {
		if got := fmt.Sprint(panelLANAddrs(tc.ifaces)); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}
