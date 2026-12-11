package keenetic

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// The same destination reaches the route batch more than once: from two lists with one exit, from
// one prefix written two ways, from two endpoints on one server (the bypass). NDM holds one route
// for it. Sent twice, the batch was refused as an invalid plan; with two comments the second
// replaced the first on the router and the cleanup that followed was refused whole over its two
// identical removals, leaving the tunnels, the routes and the raised default route in place.
func TestCompile_OneRouteLinePerIdentity(t *testing.T) {
	a, b := slotreuse_endpoint("a", "198.51.100.10"), slotreuse_endpoint("b", "198.51.100.10") // one server, two tunnels
	p := &model.Profile{
		Endpoints: []model.Endpoint{a, b},
		RoutingLists: []model.RoutingList{
			{ID: "l1", Manual: []string{"10.0.0.0/8", "10.0.0.1/8"}, Outbound: "a", Enabled: true},
			{ID: "l2", Manual: []string{"10.0.0.0/8", "172.16.0.0/12"}, Outbound: "a", Enabled: true},
		},
	}
	plan, err := Compile(p, CompileOptions{OccupiedInterfaces: map[string]bool{}})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, line := range plan.Routes {
		if first, dup := seen[RouteKey(line)]; dup {
			t.Errorf("one route written twice:\n  %s\n  %s", first, line)
		}
		seen[RouteKey(line)] = line
	}
	for _, want := range []string{
		"ip route 10.0.0.0 255.0.0.0 Wireguard10 !l1", // the first list's line stands
		"ip route 172.16.0.0 255.240.0.0 Wireguard10 !l2",
		"ip route 198.51.100.10 255.255.255.255 ISP !wr_bypass",
	} {
		if !slices.Contains(plan.Routes, want) {
			t.Errorf("missing %q in %q", want, plan.Routes)
		}
	}
	if len(plan.Routes) != 3 {
		t.Errorf("routes = %q, want three", plan.Routes)
	}

	// A plan stored by a build that still wrote the duplicate names each removal once.
	stored := &Plan{Routes: []string{
		"ip route 10.0.0.0 255.0.0.0 Wireguard10 !l1", "ip route 10.0.0.0 255.0.0.0 Wireguard10 !l2",
		"ipv6 route 2001:db8::/32 Wireguard10 !l1", "ipv6 route 2001:db8::/32 Wireguard10 !l2",
	}, Interfaces: [][]string{{"interface Wireguard10", "up"}}}
	want := []string{"no ip route 10.0.0.0 255.0.0.0 Wireguard10", "no ipv6 route 2001:db8::/32 Wireguard10", "no interface Wireguard10"}
	if got := TeardownCommands(stored); !slices.Equal(got, want) {
		t.Errorf("teardown = %q, want %q", got, want)
	}
	if got := RouteTeardownCommands(stored); !slices.Equal(got, want[:2]) {
		t.Errorf("route teardown = %q, want %q", got, want[:2])
	}
}

// A route's destination is a network. With its host bits the line read back never equals the one
// sent. An interface's own address keeps them.
func TestRouteCommands_ADestinationIsWrittenAsItsNetwork(t *testing.T) {
	got, err := RouteCommands([]Route{
		{CIDR: "192.168.1.5/24", Target: RouteTarget{Iface: "Wireguard10"}},
		{CIDR: "2001:db8::1/32", Target: RouteTarget{Iface: "Wireguard10"}},
		{CIDR: "203.0.113.7", Target: RouteTarget{Iface: "ISP"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip route 192.168.1.0 255.255.255.0 Wireguard10",
		"ipv6 route 2001:db8::/32 Wireguard10",
		"ip route 203.0.113.7 255.255.255.255 ISP",
	}
	if !slices.Equal(got, want) {
		t.Errorf("routes = %q, want %q", got, want)
	}
	e := slotreuse_endpoint("a", "198.51.100.10")
	e.Params["local_address"] = []string{"192.0.2.2/24"}
	block, err := WireguardCommands(e, WireguardOpts{Index: 10, Metric: 100})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(block, "ip address 192.0.2.2 255.255.255.0") {
		t.Errorf("the interface address lost its host bits: %q", block)
	}
}

// A tunnel's `ip global` was its place among the native endpoints, so removing, disabling or
// inserting an earlier endpoint made every later one read as changed: created again under the next
// free name, the live interface removed, and with it whatever the operator had attached to that
// name in KeeneticOS.
func TestCompile_ATunnelKeepsItsSlotWhenAnEarlierOneGoesOrComes(t *testing.T) {
	a, b := slotreuse_endpoint("a", "198.51.100.10"), slotreuse_endpoint("b", "198.51.100.11")
	first := slotreuse_first(t, &model.Profile{Endpoints: []model.Endpoint{a, b}})
	live := map[string]bool{"Wireguard10": true, "Wireguard11": true}
	owned := slotreuse_owned(first)
	bBlock := owned["b"]

	off := a
	off.Enabled = false
	c := slotreuse_endpoint("c", "198.51.100.12")
	for name, endpoints := range map[string][]model.Endpoint{
		"the earlier one removed":   {b},
		"the earlier one disabled":  {off, b},
		"a new one inserted before": {c, a, b},
	} {
		plan, err := Compile(&model.Profile{Endpoints: endpoints}, CompileOptions{OccupiedInterfaces: live, OwnedBlocks: owned})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if plan.IfaceFor["b"] != "Wireguard11" || !slices.Contains(plan.KeptInterfaces, "Wireguard11") {
			t.Errorf("%s: the unchanged tunnel moved to %q (kept %v)", name, plan.IfaceFor["b"], plan.KeptInterfaces)
		}
		priorities := map[string]string{}
		for _, block := range plan.Interfaces {
			if block[0] == "interface Wireguard11" && !slices.Equal(block, bBlock) {
				t.Errorf("%s: the kept block is not the live one:\n%q\n%q", name, block, bBlock)
			}
			for _, line := range block {
				if strings.HasPrefix(line, "ip global ") {
					if other, dup := priorities[line]; dup {
						t.Errorf("%s: %s and %s share %q", name, other, block[0], line)
					}
					priorities[line] = block[0]
				}
			}
		}
		// A new interface is created while the ones the previous plan made are still there, the one
		// about to be removed included: it takes a priority none of them holds.
		if iface := plan.IfaceFor["c"]; iface != "" {
			for _, block := range plan.Interfaces {
				if block[0] != "interface "+iface {
					continue
				}
				for _, old := range owned {
					for _, line := range old {
						if strings.HasPrefix(line, "ip global ") && slices.Contains(block, line) {
							t.Errorf("%s: the new interface takes %q, which %s holds", name, line, old[0])
						}
					}
				}
			}
		}
	}

	// A first compile is as it was: place by place.
	for i, block := range first.Interfaces {
		if want := "ip global " + []string{"100", "125"}[i]; !slices.Contains(block, want) {
			t.Errorf("first compile, interface %d: no %q in %q", i, want, block)
		}
	}
}

// Each change of the default exit placed the new ladder above the tunnel the previous plan had
// raised, 512 higher every time, and nothing brought the number down again: after about twenty
// changes Compile refused with "no room above the current global priorities", for good.
func TestCompile_TheLadderDoesNotClimbWithEveryChangeOfTheDefaultExit(t *testing.T) {
	nl := awgEndpoint()
	nl.ID, nl.Enabled, nl.Owner, nl.Engine = "nl", true, model.OwnerExternal, model.EngineExternal
	cy := awgEndpoint()
	cy.ID, cy.Enabled, cy.Owner, cy.Engine = "cy", true, model.OwnerExternal, model.EngineExternal
	iface := map[string]string{"nl": "Wireguard1", "cy": "Wireguard0"}
	const wan = 54610
	now := map[string]int{"GigabitEthernet1": wan, "Wireguard0": 10922, "Wireguard1": 5461}
	var previous *Plan
	for flip := 0; flip < 60; flip++ {
		exit := []string{"nl", "cy"}[flip%2]
		profile := &model.Profile{
			Endpoints: []model.Endpoint{nl, cy},
			Rules:     []model.Rule{{ID: "default", Default: true, Outbound: exit}},
		}
		observed := map[string]int{}
		for k, v := range now {
			observed[k] = v
		}
		plan, err := Compile(profile, CompileOptions{
			AdoptInterfaces:   map[string]string{"nl": "nwg1", "cy": "nwg0"},
			AdoptNDMNames:     iface,
			GlobalPriorityNow: observed,
			RaisedBefore:      RestoredPriorities(previous),
		})
		if err != nil {
			t.Fatalf("change %d: %v", flip, err)
		}
		top := plan.GlobalPriority[iface[exit]]
		if top <= wan || top > wan+2*GlobalPriorityStep {
			t.Fatalf("change %d: the default exit is at %d, want just above the WAN's %d", flip, top, wan)
		}
		for other, prio := range now {
			if other != iface[exit] && prio == top {
				t.Fatalf("change %d: %s still reads %d when the new ladder is written", flip, other, top)
			}
		}
		// What commit does: the new ladder, then the restore of what the previous plan raised.
		for name, prio := range plan.GlobalPriority {
			now[name] = prio
		}
		for _, block := range StaleGlobalPriorityBlocks(previous, plan) {
			n, err := strconv.Atoi(strings.TrimPrefix(block[1], "ip global "))
			if err != nil {
				t.Fatalf("restore block %q: %v", block, err)
			}
			now[strings.TrimPrefix(block[0], "interface ")] = n
		}
		previous = plan
	}
	if now["Wireguard0"] != 10922 && now["Wireguard1"] != 5461 {
		t.Errorf("neither tunnel is back at the router's own number: %v", now)
	}
}

// RestoredPriorities is what the next compile is told about the previous ladder.
func TestRestoredPriorities(t *testing.T) {
	plan := &Plan{
		Interfaces:        [][]string{{"interface Wireguard10", "ip global 125", "up"}},
		GlobalPriority:    map[string]int{"Wireguard10": 55634, "Wireguard0": 55122, "Wireguard7": 54800},
		GlobalPriorityWas: map[string]int{"Wireguard10": 0, "Wireguard0": 10922},
	}
	got := RestoredPriorities(plan)
	if len(got) != 2 || got["Wireguard10"] != 125 || got["Wireguard0"] != 10922 {
		t.Errorf("restored = %v, want the created interface's own 125, the adopted one's recorded 10922, and nothing for the unrecorded", got)
	}
	if RestoredPriorities(nil) != nil || RestoredPriorities(&Plan{}) != nil {
		t.Error("a plan with no ladder restores nothing")
	}
}

// Two Applies with the same default exit (any edit of the profile in between), then the default
// rule goes back to `direct`. The second plan recorded, as what the interface read before, the
// number the first plan had raised it to, and the restore put THAT back: the tunnel stayed above the
// WAN, the Apply reported success, and every client still left through the tunnel.
func TestStaleLadderRestore_AnInterfaceRaisedTwiceGoesBackToTheRoutersOwnNumber(t *testing.T) {
	nl := awgEndpoint()
	nl.ID, nl.Enabled, nl.Owner, nl.Engine = "nl", true, model.OwnerExternal, model.EngineExternal
	const wan, own = 54610, 5461
	compile := func(outbound string, tunnelNow int, previous *Plan) *Plan {
		t.Helper()
		plan, err := Compile(&model.Profile{
			Endpoints: []model.Endpoint{nl},
			Rules:     []model.Rule{{ID: "default", Default: true, Outbound: outbound}},
		}, CompileOptions{
			AdoptInterfaces:   map[string]string{"nl": "nwg1"},
			AdoptNDMNames:     map[string]string{"nl": "Wireguard1"},
			GlobalPriorityNow: map[string]int{"GigabitEthernet1": wan, "Wireguard1": tunnelNow},
			RaisedBefore:      RestoredPriorities(previous),
		})
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	first := compile("nl", own, nil)
	raised := first.GlobalPriority["Wireguard1"]
	if raised <= wan {
		t.Fatalf("the first plan did not raise the tunnel: %v", first.GlobalPriority)
	}
	second := compile("nl", raised, first)
	third := compile("nl", raised, second) // and once more: the number is carried, not re-read
	for name, previous := range map[string]*Plan{"after one Apply": first, "after two": second, "after three": third} {
		direct := compile(model.OutboundDirect, previous.GlobalPriority["Wireguard1"], previous)
		want := [][]string{{"interface Wireguard1", "ip global " + strconv.Itoa(own)}}
		if got := StaleGlobalPriorityBlocks(previous, direct); !slices.EqualFunc(got, want, slices.Equal[[]string]) {
			t.Errorf("%s: the restore is %v, want %v (the WAN is at %d)", name, got, want, wan)
		}
	}
	// Taking back the second Apply alone still means the state the first one left: raised.
	if second.GlobalPriorityWas["Wireguard1"] != raised {
		t.Errorf("the second plan's own rollback value = %d, want the raised %d", second.GlobalPriorityWas["Wireguard1"], raised)
	}
	// A plan stored by an earlier build carries no such number, and restores as it did.
	old := &Plan{GlobalPriority: map[string]int{"Wireguard1": raised}, GlobalPriorityWas: map[string]int{"Wireguard1": own}}
	if got := StaleGlobalPriorityBlocks(old, &Plan{}); len(got) != 1 || got[0][1] != "ip global "+strconv.Itoa(own) {
		t.Errorf("a plan without the carried number restores %v", got)
	}
}

// A plan stored by 0.6.0 after two Applies with the same default exit holds, as what the tunnel read
// before, the number the first Apply raised it to. Taken for the router's own, it was carried into
// every later plan and put back on every release: the tunnel kept the default route for good. Such a
// number is at or above the ceiling the plan's own ladder was placed on, and is not put back.
func TestLadder_ARaisedNumberStoredByAnEarlierBuildIsNeverPutBack(t *testing.T) {
	nl := awgEndpoint()
	nl.ID, nl.Enabled, nl.Owner, nl.Engine = "nl", true, model.OwnerExternal, model.EngineExternal
	cy := awgEndpoint()
	cy.ID, cy.Enabled, cy.Owner, cy.Engine = "cy", true, model.OwnerExternal, model.EngineExternal
	const wan = 54610
	stored := func() *Plan { // what 0.6.0 left after its second Apply with default = nl
		return &Plan{GlobalPriority: map[string]int{"Wireguard1": 55122}, GlobalPriorityWas: map[string]int{"Wireguard1": 55122}}
	}
	now := map[string]int{"GigabitEthernet1": wan, "Wireguard0": 10922, "Wireguard1": 55122}
	compile := func(outbound string, previous *Plan) *Plan {
		t.Helper()
		plan, err := Compile(&model.Profile{
			Endpoints: []model.Endpoint{nl, cy},
			Rules:     []model.Rule{{ID: "default", Default: true, Outbound: outbound}},
		}, CompileOptions{
			AdoptInterfaces:   map[string]string{"nl": "nwg1", "cy": "nwg0"},
			AdoptNDMNames:     map[string]string{"nl": "Wireguard1", "cy": "Wireguard0"},
			GlobalPriorityNow: now,
			RaisedBefore:      RestoredPriorities(previous),
		})
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	below := func(what string, blocks [][]string, iface string) {
		t.Helper()
		for _, block := range blocks {
			if block[0] != "interface "+iface {
				continue
			}
			n, err := strconv.Atoi(strings.TrimPrefix(block[1], "ip global "))
			if err != nil || n < 1 || n >= 10922 {
				t.Errorf("%s: %s is put back as %q, want a number below every connection the router owns (WAN %d, the other tunnel 10922)", what, iface, block[1], wan)
			}
			return
		}
		t.Errorf("%s: %s is not put back at all: %v", what, iface, blocks)
	}

	// Straight to direct.
	below("direct", StaleGlobalPriorityBlocks(stored(), compile(model.OutboundDirect, stored())), "Wireguard1")

	// The same exit applied once more by this build, then direct: the number carried on is not the raise.
	again := compile("nl", stored())
	if own := again.GlobalPriorityOwn["Wireguard1"]; own < 1 || own >= 10922 {
		t.Errorf("the plan carries %d as the router's own number for Wireguard1", own)
	}
	below("the same exit again, then direct", StaleGlobalPriorityBlocks(again, compile(model.OutboundDirect, again)), "Wireguard1")

	// To the other tunnel: the first one comes down, and the new ladder stands just above the WAN.
	other := compile("cy", stored())
	below("the other exit", StaleGlobalPriorityBlocks(stored(), other), "Wireguard1")
	if top := other.GlobalPriority["Wireguard0"]; top <= wan || top > wan+2*GlobalPriorityStep {
		t.Errorf("the new exit is at %d, want just above the WAN's %d", top, wan)
	}

	// A tunnel some earlier Apply left raised, in no plan any more, and raised again now: its number
	// on the router is not the router's own either.
	left := compile("nl", nil)
	if own := left.GlobalPriorityOwn["Wireguard1"]; own < 1 || own >= 10922 {
		t.Errorf("a number above the WAN (%d) was taken for the router's own: %d", now["Wireguard1"], own)
	}

	// An honest record of an earlier build is still used as it is.
	honest := &Plan{GlobalPriority: map[string]int{"Wireguard1": 55122}, GlobalPriorityWas: map[string]int{"Wireguard1": 5461}}
	if got := RestoredPriorities(honest); got["Wireguard1"] != 5461 {
		t.Errorf("an honest record was not kept: %v", got)
	}
}

// An interface the plan creates has no number of the router's to carry. Recorded on the next compile
// only, the plan of an unchanged profile differed from the applied one, and every automatic feed
// update was held as a change of the router's own tunnels.
func TestLadder_ACreatedInterfaceCarriesNoNumberOfTheRouters(t *testing.T) {
	a := slotreuse_endpoint("a", "198.51.100.10")
	profile := &model.Profile{Endpoints: []model.Endpoint{a}, Rules: []model.Rule{{ID: "default", Default: true, Outbound: "a"}}}
	first, err := Compile(profile, CompileOptions{OccupiedInterfaces: map[string]bool{}, GlobalPriorityNow: map[string]int{"ISP": 54610}})
	if err != nil {
		t.Fatal(err)
	}
	raised := first.GlobalPriority["Wireguard10"]
	second, err := Compile(profile, CompileOptions{
		OccupiedInterfaces: map[string]bool{"Wireguard10": true},
		OwnedBlocks:        slotreuse_owned(first),
		GlobalPriorityNow:  map[string]int{"ISP": 54610, "Wireguard10": raised},
		RaisedBefore:       RestoredPriorities(first),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.GlobalPriorityOwn) != 0 || len(second.GlobalPriorityOwn) != 0 {
		t.Errorf("a created interface carries a number: first %v, second %v", first.GlobalPriorityOwn, second.GlobalPriorityOwn)
	}
	if second.GlobalPriority["Wireguard10"] != raised {
		t.Errorf("the ladder moved on a recompile: %d, then %d", raised, second.GlobalPriority["Wireguard10"])
	}
}

// Switching routing off gives an interface back the same number any other release does.
func TestRoutingOffPriorities_UsesTheRoutersOwnNumberThePlanCarries(t *testing.T) {
	observed := map[string]int{"GigabitEthernet1": 54610, "UsbLte0": 1000, "Wireguard1": 55122, "Wireguard10": 54100}
	plan := &Plan{ // after two Applies with the same default exit
		Interfaces:        [][]string{{"interface Wireguard10", "ip global 125", "up"}},
		GlobalPriority:    map[string]int{"Wireguard1": 55122, "Wireguard10": 54100},
		GlobalPriorityWas: map[string]int{"Wireguard1": 55122, "Wireguard10": 54100},
		GlobalPriorityOwn: map[string]int{"Wireguard1": 5461},
	}
	got, err := RoutingOffPriorities(plan, observed)
	if err != nil {
		t.Fatal(err)
	}
	if got["Wireguard1"] != 5461 || got["Wireguard10"] != 125 {
		t.Errorf("routing off = %v, want the adopted tunnel at its own 5461 and the created one at its block's 125", got)
	}
}
