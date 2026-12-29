package server

import (
	"fmt"
	"testing"

	"wayhop/internal/pbr"
)

// The router's own traffic, its tunnels' packets first of all, is neither a device's nor "direct"; and a
// device's flow to a network behind a tunnel leaves by that tunnel although no list sent it there.
func TestConntrackSummaryTellsTheRoutersOwnTraffic(t *testing.T) {
	plan := &pbr.Plan{Mask: 0x00ff0000, Egresses: []pbr.Egress{
		{Tag: "direct", Kind: pbr.EgressWAN, Mark: 0x10000, Table: 254},
		{Tag: "nl", Kind: pbr.EgressInterface, Iface: "awg1", Mark: 0x20000, Table: 151},
	}}
	row := func(src, dst, back string, mark, bytes int) string {
		return fmt.Sprintf("ipv4 2 udp 17 59 src=%s dst=%s sport=40000 dport=443 packets=1 bytes=%d "+
			"src=%s dst=%s sport=443 dport=40000 packets=1 bytes=0 [ASSURED] mark=%d zone=0 use=2\n", src, dst, bytes, dst, back, mark)
	}
	table := row("203.0.113.2", "198.51.100.9", "203.0.113.2", 0, 9000) + // the tunnel's packets to its server
		row("10.77.0.2", "198.51.100.10", "10.77.0.2", 0, 5) + // a check of the router's through the tunnel
		row("192.168.77.20", "10.44.0.7", "10.77.0.2", 0x10000, 700) + // a network behind the tunnel
		row("192.168.77.20", "198.51.100.11", "203.0.113.2", 0x10000, 30) + // by the provider
		row("192.168.77.21", "198.51.100.12", "10.77.0.2", 0x20000, 100) + // a list's
		row("198.51.100.20", "203.0.113.2", "198.51.100.20", 0, 50) + // the tunnel's server called back
		row("192.168.77.21", "192.168.77.1", "192.168.77.21", 0, 6) + // the router's own panel
		"ipv4 2 tcp 6 99 ESTABLISHED src=198.51.100.21 dst=203.0.113.2 sport=40000 dport=8443 packets=1 bytes=8 " +
		"src=192.168.77.22 dst=198.51.100.21 sport=443 dport=40000 packets=1 bytes=400 [ASSURED] mark=0 zone=0 use=2\n" // a forwarded port
	labels := traceLabels{mask: plan.Mask, markExit: markExitResolverFrom(plan, nil), ifaceExit: ifaceExits(plan),
		localIface: localIfaceFrom(map[string]string{"192.168.77.1": "br-lan", "10.77.0.2": "awg1", "203.0.113.2": "wan"}),
		ifaceMarks: map[string][]uint32{"awg1": {0x20000}}}
	_, _, exits, clients := conntrackSummary(table, labels, nil, 80)
	if exits[traceExitRouter] != 9056 || exits["direct"] != 438 || exits["nl"] != 805 {
		t.Errorf("totals per exit %v", exits)
	}
	for _, c := range clients {
		if want := c.IP == "203.0.113.2" || c.IP == "10.77.0.2"; c.Router != want {
			t.Errorf("%s: router %v, want %v", c.IP, c.Router, want)
		}
	}
	for _, c := range clients {
		if internetHost(c.IP) && !c.Router {
			t.Errorf("%s is listed as a device of this network", c.IP)
		}
		if c.IP == "192.168.77.22" && (c.UpBytes != 400 || c.DownBytes != 8) {
			t.Errorf("a forwarded port: the device sent %d and received %d, want 400 and 8", c.UpBytes, c.DownBytes)
		}
	}
	if len(clients) != 5 {
		t.Errorf("clients %d, want 5", len(clients))
	}
}
