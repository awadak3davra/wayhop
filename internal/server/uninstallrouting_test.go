package server

import (
	"context"
	"reflect"
	"testing"

	"wayhop/internal/keenetic"
	"wayhop/internal/nativeplan"
	"wayhop/internal/platform"
)

func uninstallKeeneticRev(blocks ...[]string) *appliedRevision {
	rev := &appliedRevision{Rev: "r"}
	rev.Materialization.SchemaVersion = ExecutionSnapshotSchemaV1
	rev.Materialization.Native = &executionNativeMaterializationV1{Delta: executionNativeDeltaV1{Reconcile: nativeplan.Reconciliation{
		Platform: platform.Keenetic,
		Target:   &nativeplan.Plan{Platform: platform.Keenetic, Keenetic: &keenetic.Plan{Interfaces: blocks}},
	}}}
	return rev
}

// Uninstall removes only the interfaces an applied plan created and the router still has, each once:
// never an interface of the router's own, never one already gone.
func TestCreatedNDMInterfacesNamesOnlyWayHopsLiveSlots(t *testing.T) {
	w10 := []string{"interface Wireguard10", "description wr-a"}
	w11 := []string{"interface Wireguard11", "description wr-b"}
	w12 := []string{"interface Wireguard12", "description wr-c"}
	running := "interface Wireguard0\n    description home\n!\ninterface Wireguard10\n!\ninterface Wireguard11\n!\n"
	plan := createdNDMInterfaces(running, nil, uninstallKeeneticRev(w10, w12), uninstallKeeneticRev(w10, w11))
	if plan == nil {
		t.Fatal("no interface to remove")
	}
	if got, want := keenetic.CreatedInterfaces(plan), []string{"Wireguard10", "Wireguard11"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("removed %v, want %v", got, want)
	}
	if len(plan.Routes) != 0 || len(plan.GlobalPriority) != 0 {
		t.Fatalf("the removal carries more than interfaces: %+v", plan)
	}
	if createdNDMInterfaces("interface Wireguard0\n", uninstallKeeneticRev(w10)) != nil {
		t.Fatal("an interface the router does not have was named")
	}
}

// `wayhop routing-off` is the panel's switch, recorded as switched off by uninstall.
func TestUninstallRoutingSwitchesRoutingOff(t *testing.T) {
	s, fake, _ := routingtest_server(t)
	if err := s.UninstallRouting(context.Background(), s.applyStateDir+"/config.json"); err != nil {
		t.Fatalf("uninstall routing: %v", err)
	}
	off := s.routingOffRecord()
	if off == nil || off.By != routingByUninstall {
		t.Fatalf("record = %+v", off)
	}
	if calls := fake.snapshot(); !routingtest_has(calls, "kernelTeardown") || !routingtest_has(calls, "core:ensure_absent") {
		t.Fatalf("routing was not removed: %v", calls)
	}
}
