package keenetic

import (
	"slices"
	"testing"
)

// AdoptRoutes: a route the router carried before WayHop wrote it is the operator's, and stays so from
// plan to plan while it is there; a route WayHop wrote is present on the next Apply because WayHop put
// it there and stays WayHop's.
func TestAdoptRoutesCarriesTheOperatorsRoutesForward(t *testing.T) {
	const (
		operators = "ip route 198.51.100.7 255.255.255.255 ISP"
		ours      = "ip route 203.0.113.0 255.255.255.0 Wireguard10"
	)
	routes := []string{ours + " auto", operators + " !wr_bypass"}
	live := map[string]bool{operators: true}
	present := func(identity string) bool { return live[identity] }

	first := &Plan{Routes: routes}
	AdoptRoutes(first, nil, present)
	if !slices.Equal(first.AdoptedRoutes, []string{operators}) {
		t.Fatalf("first Apply adopted %q, want only the operator's route", first.AdoptedRoutes)
	}
	if got := TeardownCommands(first); slices.Contains(got, "no "+operators) || !slices.Contains(got, "no "+ours) {
		t.Fatalf("teardown = %q", got)
	}
	if got := RouteTeardownCommands(first); !slices.Equal(got, []string{"no " + ours}) {
		t.Fatalf("routing-off teardown = %q", got)
	}
	if got := OwnedRoutes(first); !slices.Equal(got, []string{ours + " auto"}) {
		t.Fatalf("owned routes = %q", got)
	}

	// Second Apply: both are on the router now (ours because the first Apply wrote it, the operator's
	// still under the operator's line with WayHop's comment merged into it).
	live[ours] = true
	second := &Plan{Routes: routes}
	AdoptRoutes(second, first, present)
	if !slices.Equal(second.AdoptedRoutes, []string{operators}) {
		t.Fatalf("second Apply adopted %q, want only the operator's route", second.AdoptedRoutes)
	}

	// The operator deleted their route: from now on WayHop writes it and owns it.
	delete(live, operators)
	third := &Plan{Routes: routes}
	AdoptRoutes(third, second, present)
	if len(third.AdoptedRoutes) != 0 {
		t.Fatalf("third Apply adopted %q, want none", third.AdoptedRoutes)
	}
	// And once WayHop wrote it, a later Apply does not take it for the operator's.
	live[operators] = true
	fourth := &Plan{Routes: routes}
	AdoptRoutes(fourth, third, present)
	if len(fourth.AdoptedRoutes) != 0 {
		t.Fatalf("fourth Apply adopted %q, want none", fourth.AdoptedRoutes)
	}

	// Without an observation nothing is adopted.
	none := &Plan{Routes: routes}
	AdoptRoutes(none, nil, nil)
	if none.AdoptedRoutes != nil {
		t.Fatalf("adopted without an observation: %q", none.AdoptedRoutes)
	}
}
