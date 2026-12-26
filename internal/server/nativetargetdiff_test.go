package server

import (
	"slices"
	"testing"

	"wayhop/internal/keenetic"
	"wayhop/internal/nativeplan"
)

// The Apply that creates a KeeneticOS tunnel records no kept interface and every plan after it keeps
// that tunnel. Taken for a change, it asked for an Apply that installs nothing after each restart, and
// held every automatic list update as one that changes the router's own tunnels.
func TestAKeptTunnelIsNotAChangeOfThePlan(t *testing.T) {
	made := [][]string{{"interface Wireguard10", "description awg"}}
	first := &nativeplan.Plan{Keenetic: &keenetic.Plan{Interfaces: made, RunningConfigRev: "a"}}
	later := &nativeplan.Plan{Keenetic: &keenetic.Plan{Interfaces: made, RunningConfigRev: "b", KeptInterfaces: []string{"Wireguard10"}}}
	if diff := nativeTargetDiff(first, later); len(diff) != 0 {
		t.Errorf("the same tunnel read as a change in %v", diff)
	}
	later.Keenetic.Interfaces = [][]string{{"interface Wireguard10", "description other"}}
	if diff := nativeTargetDiff(first, later); !slices.Contains(diff, "Keenetic.Interfaces") {
		t.Errorf("a tunnel with other commands passed as the same: %v", diff)
	}
}
