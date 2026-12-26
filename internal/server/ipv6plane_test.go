package server

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"wayhop/internal/failover"
	"wayhop/internal/pbr"
)

// An Apply points a group's IPv6 table at its member whatever the member carries. The table read as already
// fine, and the list's IPv6 went into a tunnel that drops it with no answer, instead of being refused.
func TestSyncV6RefusesAMemberWithoutIPv6(t *testing.T) {
	tables := &fakeTables{noV6: map[string]bool{"awg1": true}}
	r := &kernelTableRoutes{s: &Server{}, ctx: context.Background(), io: *tables.io(),
		live: map[bool]map[int]string{false: {151: "awg1", 152: "awg2"}, true: {151: "awg1", 152: "awg2"}}}
	r.syncV6([]failover.TableUnit{
		{Key: failover.UnitKey{Table: 151}, Iface: map[string]string{"a": "awg1", "b": "awg2"}, Candidates: []string{"a", "b"}},
		{Key: failover.UnitKey{Table: 152}, Iface: map[string]string{"a": "awg1", "b": "awg2"}, Candidates: []string{"a", "b"}},
	})
	if want := []string{"v6 unreachable 151"}; !reflect.DeepEqual(tables.writes, want) {
		t.Errorf("writes %v, want %v", tables.writes, want)
	}
}

// NDM rebuilds the IPv6 nat table without WayHop's masquerade, so the hook answers that rebuild too, and
// only for a program that has the rule.
func TestKeeneticHookAnswersIPv6NATRebuild(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		plan := &pbr.Plan{Mask: 0x00ff0000, Egresses: []pbr.Egress{{Tag: "nl", Kind: pbr.EgressInterface, Iface: "nwg1", Mark: 0x00020000, Table: 151}},
			Zones: []pbr.Zone{{Name: "list_alpha", EgressTag: "nl", V4: []string{"203.0.113.0/24"}, Mark: 0x00020000}}}
		if v6 {
			plan.Zones[0].V6 = []string{"2001:db8:5::/48"}
		}
		artifact, err := buildKeeneticKernelIpsetArtifact(plan, exactKernelOptions(), keeneticPBROptions("eth3"), keeneticPBRTestTools())
		if err != nil {
			t.Fatal(err)
		}
		hook, err := renderKeeneticPBRHook(artifact.Script)
		if err != nil || strings.Contains(hook, "|nat:ip6tables) ;;") != v6 {
			t.Errorf("IPv6 %v (%v): %.400s", v6, err, hook)
		}
	}
}
