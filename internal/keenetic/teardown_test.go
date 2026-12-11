package keenetic

import (
	"strings"
	"testing"

	"wayhop/internal/model"
)

func TestTeardownCommands(t *testing.T) {
	awg := awgEndpoint()
	awg.ID, awg.Enabled = "awg-example", true
	p := &model.Profile{
		Endpoints: []model.Endpoint{awg},
		RoutingLists: []model.RoutingList{
			{ID: "ru", Manual: []string{"198.51.100.0/24"}, Outbound: model.OutboundDirect, Enabled: true}, // → ISP auto-less
			{ID: "banks", Manual: []string{"198.19.0.0/16"}, Outbound: "awg-example", Enabled: true},
			{ID: "blk", Manual: []string{"192.0.2.0/24"}, Outbound: model.OutboundBlock, Enabled: true},
		},
	}
	plan, err := Compile(p, CompileOptions{BaseIndex: 10})
	if err != nil {
		t.Fatal(err)
	}
	cmds := TeardownCommands(plan)
	joined := strings.Join(cmds, "\n")

	for _, w := range []string{
		"no ip route 198.19.0.0 255.255.0.0 Wireguard10", // list route removed
		"no ip route 192.0.2.0 255.255.255.0 reject",     // blackhole removed
		"no interface Wireguard10",                       // native interface removed
	} {
		if !strings.Contains(joined, w) {
			t.Errorf("missing teardown %q\n--- got ---\n%s", w, joined)
		}
	}
	// Comments stripped from the `no` form (route key only).
	if strings.Contains(joined, "!") {
		t.Errorf("teardown route should drop the !comment: %s", joined)
	}
	// Routes are torn down before interfaces.
	iRoute := strings.Index(joined, "no ip route")
	iIface := strings.Index(joined, "no interface")
	if iRoute < 0 || iIface < 0 || iRoute > iIface {
		t.Errorf("routes must be removed before interfaces (route@%d iface@%d)", iRoute, iIface)
	}
}

func TestRouteKey(t *testing.T) {
	cases := map[string]string{
		"ip route 198.51.100.0 255.255.255.0 ISP auto !RU_direct": "ip route 198.51.100.0 255.255.255.0 ISP",
		"ip route 203.0.113.10 255.255.255.255 ISP !wr_bypass":    "ip route 203.0.113.10 255.255.255.255 ISP",
		"ip route 192.0.2.0 255.255.255.0 reject":                 "ip route 192.0.2.0 255.255.255.0 reject",
		// v6 identity is 4 tokens (slash-CIDR, no separate mask) — the trailing !comment/reject must
		// still be stripped so the `no` removal matches.
		"ipv6 route 2001:db8::/32 Wireguard10 !ru":  "ipv6 route 2001:db8::/32 Wireguard10",
		"ipv6 route 2001:db8:1::/48 reject !blk":    "ipv6 route 2001:db8:1::/48 reject",
		"ipv6 route 2001:db8::/32 Wireguard10 auto": "ipv6 route 2001:db8::/32 Wireguard10",
	}
	for in, want := range cases {
		if got := routeKey(in); got != want {
			t.Errorf("routeKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestRouteTeardownCommandsKeepsInterfaces: turning routing off removes the routes a plan added and
// never the interfaces, which stay up (unrouted) so turning routing back on is instant.
func TestRouteTeardownCommandsKeepsInterfaces(t *testing.T) {
	awg := awgEndpoint()
	awg.ID, awg.Enabled = "awg-x", true
	p := &model.Profile{
		Endpoints: []model.Endpoint{awg},
		RoutingLists: []model.RoutingList{
			{ID: "banks", Manual: []string{"198.19.0.0/16"}, Outbound: "awg-x", Enabled: true},
			{ID: "blk", Manual: []string{"192.0.2.0/24"}, Outbound: model.OutboundBlock, Enabled: true},
		},
	}
	plan, err := Compile(p, CompileOptions{BaseIndex: 10})
	if err != nil {
		t.Fatal(err)
	}
	cmds := RouteTeardownCommands(plan)
	if len(cmds) != len(plan.Routes) || len(cmds) == 0 {
		t.Fatalf("one removal per route: got %d for %d routes", len(cmds), len(plan.Routes))
	}
	joined := strings.Join(cmds, "\n")
	for _, w := range []string{"no ip route 198.19.0.0 255.255.0.0 Wireguard10", "no ip route 192.0.2.0 255.255.255.0 reject"} {
		if !strings.Contains(joined, w) {
			t.Errorf("missing route removal %q\n--- got ---\n%s", w, joined)
		}
	}
	if strings.Contains(joined, "interface") || strings.Contains(joined, "!") {
		t.Errorf("route removals must name no interface block and carry no comment:\n%s", joined)
	}
	for i, r := range plan.Routes {
		if "no "+RouteKey(r) != cmds[i] {
			t.Errorf("RouteKey(%q) disagrees with the removal %q", r, cmds[i])
		}
	}
	if RouteTeardownCommands(nil) != nil {
		t.Error("a nil plan has nothing to remove")
	}
}

// CreatedInterfaces names exactly the interfaces TeardownCommands removes: the slots WayHop owns.
func TestCreatedInterfaces(t *testing.T) {
	awg := awgEndpoint()
	awg.ID, awg.Enabled = "awg-example", true
	plan, err := Compile(&model.Profile{Endpoints: []model.Endpoint{awg}}, CompileOptions{
		OccupiedInterfaces: map[string]bool{"Wireguard10": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := CreatedInterfaces(plan)
	if len(got) != 1 || got[0] != "Wireguard11" || plan.IfaceFor["awg-example"] != "Wireguard11" {
		t.Fatalf("created %v, IfaceFor %v", got, plan.IfaceFor)
	}
	for _, command := range TeardownCommands(plan) {
		if strings.HasPrefix(command, "no interface ") && command != "no interface "+got[0] {
			t.Fatalf("teardown removes %q, not named by CreatedInterfaces %v", command, got)
		}
	}
	if CreatedInterfaces(nil) != nil {
		t.Fatal("a nil plan creates nothing")
	}
}
