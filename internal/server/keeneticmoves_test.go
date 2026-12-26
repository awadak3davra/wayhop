package server

import (
	"context"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/keenetic"
	"wayhop/internal/nativeplan"
	"wayhop/internal/platform"
)

// The WireGuard component leaves the router (removed in KeeneticOS, or an older firmware put back) and its
// interfaces go with it. The connection's way back is WayHop's plugin, and the Apply that moves it there
// has nothing of NDM's left to take down.
func TestKeeneticConnectionMovesBackToThePluginWithoutTheComponent(t *testing.T) {
	desired, host, capture := keeneticCreateTuple(t, nil)
	first, ndm := keeneticslot_applied(t, desired, host, capture)
	delete(ndm.ifaces, first.Native.Delta.Reconcile.Target.Keenetic.IfaceFor["native"])

	probe := hostTestProbe(desired)
	probe.Platform = string(platform.Keenetic)
	probe.RawCapabilities.Platform = string(platform.Keenetic)
	probe.RawCapabilities.Native = map[string]bool{}
	probe.RawCapabilities.Installable = map[string]string{"wireguard": "wireguard", "amneziawg": "wireguard"}
	probe.RawCapabilities.NetifdProtos = nil
	probe.NativeOperations = keeneticProductionNativeOperations()
	gone, err := newHostSnapshot(desired, probe, nil)
	if err != nil {
		t.Fatal(err)
	}
	now, err := captureExecutionNativeFrom(context.Background(), desired, ExecutionHostFactsV1{Host: gone}, nil, ndm.readConfig)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	next, _, err := materialize(materializeInput{desired: desired, host: ExecutionHostFactsV1{Host: gone}, native: &now, previous: &first})
	if err != nil {
		t.Fatalf("the Apply that moves the connection to the plugin: %v", err)
	}
	if len(next.Plugins) != 1 || next.Plugins[0].ID != "native" {
		t.Fatalf("plugins = %+v", next.Plugins)
	}
	if err := ndm.adapter().commit(context.Background(), next.Native.Delta.Reconcile); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

// keeneticmoves_rewritten is a router where the operator deleted the route a committed Apply had adopted,
// after the start that followed.
func keeneticmoves_rewritten(t *testing.T) (nativeplan.Plan, *fakeNDM) {
	t.Helper()
	target := exactKeeneticTestTarget()
	target.Keenetic.Routes = operatorRouteTargetRoutes()
	target.Keenetic.AdoptedRoutes = []string{"ip route 198.51.100.7 255.255.255.255 ISP"}
	ndm := newFakeNDM()
	if err := ndm.adapter().prepare(context.Background(), target); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if err := ndm.adapter().commit(context.Background(), exactKeeneticReconciliation(target, nil)); err != nil {
		t.Fatalf("a start without the operator's route: %v\n%s", err, strings.Join(ndm.calls, "\n"))
	}
	return target, ndm
}

// An adopted route the operator deleted later is no reason to take the VPN down at the next start, and
// the one WayHop writes in its place is WayHop's to remove.
func TestKeeneticAdoptedRouteDeletedLaterIsWrittenAgain(t *testing.T) {
	const written = "ip route 198.51.100.7 255.255.255.255 ISP !wr_bypass"
	target, ndm := keeneticmoves_rewritten(t)
	if !slices.Contains(ndm.routes, written) {
		t.Fatalf("routes = %q", ndm.routes)
	}
	if changed, err := ndm.adapter().routingOff(context.Background(), target); err != nil || !changed || len(ndm.routes) != 0 {
		t.Errorf("routing off: changed %v, err %v, left %q", changed, err, ndm.routes)
	}

	target, ndm = keeneticmoves_rewritten(t)
	if err := ndm.adapter().abort(context.Background(), target); err != nil || len(ndm.routes) != 0 {
		t.Errorf("abort: %v, left %q", err, ndm.routes)
	}

	// The next Apply owns it, and one that has no use for it takes it down.
	target, ndm = keeneticmoves_rewritten(t)
	previous := reclaimKeeneticRoutes(target.Keenetic, ndm.render(), nil)
	next := exactKeeneticTestTarget()
	next.Keenetic.Routes = operatorRouteTargetRoutes()
	adoptFrom(&next, previous, ndm.render())
	if len(next.Keenetic.AdoptedRoutes) != 0 || !slices.Contains(keenetic.TeardownCommands(previous), operatorOwnRouteRemoval) {
		t.Errorf("adopted again: %q, teardown %q", next.Keenetic.AdoptedRoutes, keenetic.TeardownCommands(previous))
	}

	// The operator's own line is still theirs.
	still := reclaimKeeneticRoutes(target.Keenetic, operatorOwnRoutePrinted+" !wr_bypass", nil)
	if len(still.AdoptedRoutes) != 1 || target.Keenetic.AdoptedRoutes == nil {
		t.Errorf("the operator's route was taken over: %+v", still.AdoptedRoutes)
	}
}

// The default went through the operator's own interface, which they have deleted since: there is no
// priority to put back, and the command that would do it creates an empty interface.
func TestKeeneticPriorityIsNotRestoredOnADeletedInterface(t *testing.T) {
	desired, host, capture := keeneticCreateTuple(t, nil)
	artifact, err := buildExecutionNativeArtifactV1(desired, host, capture, nil)
	if err != nil {
		t.Fatal(err)
	}
	previous := &nativeplan.Plan{Platform: platform.Keenetic, Keenetic: &keenetic.Plan{
		GlobalPriority: map[string]int{"Wireguard0": 1100}, GlobalPriorityWas: map[string]int{"Wireguard0": 700}}}
	for _, exists := range []bool{true, false} {
		if delete(artifact.Capture.GlobalPriorities, "Wireguard0"); exists {
			artifact.Capture.GlobalPriorities["Wireguard0"] = 1100
		}
		delta, err := buildExecutionNativeDeltaV1(previous, artifact, host.CapabilitySet)
		if err != nil {
			t.Fatal(err)
		}
		if got := delta.Reconcile.KeeneticPriorityRestore; (len(got) == 1) != exists {
			t.Errorf("interface there %v: restore %q", exists, got)
		}
	}
}
