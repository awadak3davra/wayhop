package server

import (
	"context"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/keenetic"
	"wayhop/internal/nativeplan"
)

// The operator had this host route before WayHop's first Apply (e.g. a manual route to the VPN
// server through the ISP). WayHop's plan emits the same identity as its anti-loop bypass.
const operatorOwnRoute = "ip route 198.51.100.7 255.255.255.255 ISP auto"

// operatorOwnRoutePrinted is the same route as KeeneticOS 5.x prints it: a /32 without its mask.
const operatorOwnRoutePrinted = "ip route 198.51.100.7 ISP auto"

const operatorOwnRouteRemoval = "no ip route 198.51.100.7 255.255.255.255 ISP"

func operatorRouteTargetRoutes() []string {
	return []string{"ip route 203.0.113.0 255.255.255.0 Wireguard10 auto", "ip route 198.51.100.7 255.255.255.255 ISP !wr_bypass"}
}

// adoptFrom marks the target's routes the running config already carries, as the compile does.
func adoptFrom(target *nativeplan.Plan, previous *keenetic.Plan, running string) {
	present := keeneticPresentIdentities(running)
	keenetic.AdoptRoutes(target.Keenetic, previous, func(identity string) bool { return present[identity] })
}

// A failed commit's cleanup must not delete the operator's own pre-existing route (hunt 3A, F2).
func TestKeeneticFailedCommitKeepsOperatorsOwnRoute(t *testing.T) {
	runner := &exactKeeneticRecordRunner{failAt: 1} // the route batch is refused
	adapter, _ := newExactKeeneticNativeAdapter(runner)
	target := exactKeeneticTestTarget()
	target.Keenetic.Routes = operatorRouteTargetRoutes()
	baseline := exactKeeneticBaselineConfig + "\n" + operatorOwnRoutePrinted
	adoptFrom(&target, nil, baseline)
	if !slices.Equal(target.Keenetic.AdoptedRoutes, []string{"ip route 198.51.100.7 255.255.255.255 ISP"}) {
		t.Fatalf("adopted = %q, want the operator's route", target.Keenetic.AdoptedRoutes)
	}
	adapter.readConfig = exactKeeneticConfigReader(baseline, baseline, baseline)
	if err := adapter.commit(context.Background(), exactKeeneticReconciliation(target, nil)); err == nil {
		t.Fatal("commit should fail")
	}
	if slices.ContainsFunc(runner.batches[0], func(c string) bool { return strings.Contains(c, "198.51.100.7") }) {
		t.Errorf("the operator's route was re-sent (NDM would land WayHop's comment on it): %q", runner.batches[0])
	}
	var sent []string
	for _, b := range runner.batches[1:] {
		sent = append(sent, b...)
	}
	if slices.Contains(sent, operatorOwnRouteRemoval) {
		t.Errorf("the failed Apply's cleanup removed the operator's own route %q: %q", operatorOwnRoute, sent)
	}
	if !slices.Contains(sent, "no ip route 203.0.113.0 255.255.255.0 Wireguard10") {
		t.Errorf("the cleanup no longer removes WayHop's own route: %q", sent)
	}
}

// Switching routing off must not delete the operator's own pre-existing route either.
func TestKeeneticRoutingOffKeepsOperatorsOwnRoute(t *testing.T) {
	runner := &exactKeeneticRecordRunner{}
	adapter, _ := newExactKeeneticNativeAdapter(runner)
	target := exactKeeneticTestTarget()
	target.Keenetic.Routes = operatorRouteTargetRoutes()
	target.Keenetic.AdoptedRoutes = []string{"ip route 198.51.100.7 255.255.255.255 ISP"}
	running := exactKeeneticTargetRunningConfig(target)
	// What NDM shows: the operator's route, carrying WayHop's comment after a merge.
	running = strings.Replace(running, "ip route 198.51.100.7 255.255.255.255 ISP !wr_bypass", operatorOwnRoutePrinted+" !wr_bypass", 1)
	after := strings.Join(append(keeneticOSPrinted(target.Keenetic.Interfaces...), operatorOwnRoutePrinted), "\n")
	adapter.readConfig = exactKeeneticConfigReader(running, after)
	if _, err := adapter.routingOff(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	var sent []string
	for _, b := range runner.batches {
		sent = append(sent, b...)
	}
	if slices.Contains(sent, operatorOwnRouteRemoval) {
		t.Errorf("routing off removed the operator's own route %q: %q", operatorOwnRoute, sent)
	}
	if !slices.Contains(sent, "no ip route 203.0.113.0 255.255.255.0 Wireguard10") {
		t.Errorf("routing off no longer removes WayHop's own route: %q", sent)
	}
}

// An adopted route is verified by identity: the operator's line, whatever it carries after it.
func TestKeeneticAdoptedRouteVerifiesByIdentity(t *testing.T) {
	target := exactKeeneticTestTarget()
	target.Keenetic.Routes = operatorRouteTargetRoutes()
	target.Keenetic.AdoptedRoutes = []string{"ip route 198.51.100.7 255.255.255.255 ISP"}
	printed := strings.Join(append(keeneticOSPrinted(target.Keenetic.Interfaces...),
		"ip route 203.0.113.0 255.255.255.0 Wireguard10 auto", operatorOwnRoutePrinted), "\n")
	if !verifyExactKeeneticRunningConfig(target, nil, nil, printed) {
		t.Fatal("the operator's route under its own line failed the read-back")
	}
	gone := strings.Join(append(keeneticOSPrinted(target.Keenetic.Interfaces...),
		"ip route 203.0.113.0 255.255.255.0 Wireguard10 auto"), "\n")
	if verifyExactKeeneticRunningConfig(target, nil, nil, gone) {
		t.Fatal("an adopted route the router no longer carries passed the read-back")
	}
	// An entry that names no route of the plan would shield something the plan does not describe.
	bad := exactKeeneticTestTarget()
	bad.Keenetic.AdoptedRoutes = []string{"ip route 198.51.100.7 255.255.255.255 ISP"}
	if validExactKeeneticTarget(bad) {
		t.Fatal("an adopted route outside the plan's routes was accepted")
	}
}
