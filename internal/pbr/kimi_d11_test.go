package pbr

import (
	"net/netip"
	"strings"
	"testing"

	"wayhop/internal/model"
)

func TestKimiD11ScopedRemoteListIsNotSourceOnlyInGuard(t *testing.T) {
	plan := kimiD11RemotePlan(t, []string{"203.0.113.0/24"}, true)
	zone := plan.Zones[0]
	if !zone.SrcScoped || zone.RemoteList == "" {
		t.Fatalf("setup: wanted a source-scoped remote zone, got %+v", zone)
	}
	// No source-only match (that dropped all of the device's traffic). Guarding the remote members
	// themselves is a separate, deferred gap (D11 #1): none at all is accepted here for now.
	for _, match := range zoneMatches(zone) {
		if !strings.Contains(match, " daddr @rlist_") {
			t.Errorf("remote destination zone produced non-destination guard match %q", match)
		}
	}
}

func TestKimiD11DynamicZoneDoesNotBroadenPrivateGuard(t *testing.T) {
	private := netip.MustParsePrefix("10.88.0.0/16")
	open := model.RoutingList{ID: "open", Manual: []string{private.String()}, Outbound: "tunnel", Enabled: true}
	plan := kimiD11RemotePlan(t, []string{"203.0.113.0/24"}, false, open)
	named, swept := plan.GuardJudgedPrivate()
	for _, got := range append(named, swept...) {
		if got == private {
			t.Fatalf("an unrelated open list's private prefix entered the guard: named %v, swept %v", named, swept)
		}
	}
}

func kimiD11RemotePlan(t *testing.T, cidrs []string, scoped bool, extra ...model.RoutingList) *Plan {
	t.Helper()
	const source = "https://example.test/remote.srs"
	list := model.RoutingList{ID: "remote", Source: source, Outbound: "locked", Enabled: true}
	p := &model.Profile{
		Endpoints: []model.Endpoint{{
			ID: "tunnel", Engine: model.EngineExternal, Enabled: true,
			Params: map[string]any{"interface": "tun0"},
		}},
		Groups: []model.Group{{
			ID: "locked", Type: model.GroupFallback, Members: []string{"tunnel"}, KillSwitch: true,
		}},
	}
	if scoped {
		p.DeviceGroups = []model.DeviceGroup{{
			ID: "selected", Members: []model.DeviceMember{{IP: "192.0.2.10"}},
		}}
		list.ScopeMode = "only"
		list.ScopeGroups = []string{"selected"}
	}
	p.RoutingLists = append([]model.RoutingList{list}, extra...)
	plan, warnings, err := Compile(p, Options{
		FastDNS: true,
		RemoteSets: map[string]RemoteSet{
			"remote": {Source: source, CIDRs: cidrs},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("Compile warnings: %+v", warnings)
	}
	remoteZones := 0
	for _, z := range plan.Zones {
		if z.RemoteList == "remote" {
			remoteZones++
			if len(z.V4)+len(z.V6)+len(z.Domains) != 0 {
				t.Fatalf("setup: remote content leaked into static fields: %+v", z)
			}
		}
	}
	if len(plan.Zones) != 1+len(extra) || remoteZones != 1 {
		t.Fatalf("setup: wanted one remote-only zone plus extras, got %+v", plan.Zones)
	}
	return plan
}
