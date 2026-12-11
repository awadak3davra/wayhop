package server

import (
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/pbr"
)

// opusD22WireGuardEndpoint is what importing a plain WireGuard .conf produces: Engine sing-box,
// protocol wireguard. On KeeneticOS NDM creates it natively (interface WireguardN, device nwgN).
func opusD22WireGuardEndpoint(id string) model.Endpoint {
	e := executionAWGEndpoint(id)
	e.Engine, e.Protocol = model.EngineSingBox, model.ProtoWireGuard
	e.Server = "198.51.100.44"
	return e
}

// D22: a routing list sent to a plain WireGuard endpoint that NDM creates natively, in fast mode with
// the ipset plane carrying lists (ListsViaIpset), through the real Apply entry point (materialize).
// The list must be carried by SOME plane: a kernel zone through nwgN, an NDM static route, or a core.
func TestOpusD22NativeWireGuardListIsCarried(t *testing.T) {
	for _, mode := range []string{"fast", "hybrid"} {
		t.Run(mode, func(t *testing.T) { opusD22Case(t, mode) })
	}
}

func opusD22Case(t *testing.T, mode string) {
	desired, facts, capture := keeneticKernelListTuple(t)
	desired.Config.RoutingMode = mode
	profile := desired.Profile
	profile.Endpoints = append(profile.Endpoints, opusD22WireGuardEndpoint("wg"))
	profile.RoutingLists = append(profile.RoutingLists, model.RoutingList{
		ID: "to-wg", Name: "to-wg", Enabled: true, Outbound: "wg", Manual: []string{"198.18.0.0/24"},
	})
	desired, err := newDesiredSnapshot(desired.Config, profile, 11)
	if err != nil {
		t.Fatal(err)
	}
	if desiredRoutingMode(desired.Config) != mode || !capture.ListsViaIpset {
		t.Fatalf("fixture: mode %q, ListsViaIpset %v", desiredRoutingMode(desired.Config), capture.ListsViaIpset)
	}
	m := materializeKeeneticKernel(t, desired, facts, capture)
	if m.Native == nil || m.Kernel.Plan == nil {
		t.Fatalf("fixture: native %v, kernel plan %v", m.Native != nil, m.Kernel.Plan != nil)
	}
	target := m.Native.Delta.Reconcile.Target
	wg := nativeDecision(t, target, "wg")
	if wg.Path != nativeplan.PathNativeCreate || !strings.HasPrefix(wg.Interface, "Wireguard") {
		t.Fatalf("fixture: the WireGuard endpoint is not created by NDM: %+v", wg)
	}
	device := keeneticKernelName(wg.Interface)

	// What each plane does with the list.
	var zone *pbr.Zone
	for i := range m.Kernel.Plan.Zones {
		if m.Kernel.Plan.Zones[i].Name == "list_"+"to_wg" || strings.Contains(m.Kernel.Plan.Zones[i].Name, "to_wg") {
			zone = &m.Kernel.Plan.Zones[i]
		}
	}
	var coreZone bool
	for _, z := range m.Kernel.Plan.CoreZones {
		coreZone = coreZone || strings.Contains(z.Name, "to_wg")
	}
	var ndmRoute bool
	for _, r := range target.Keenetic.Routes {
		ndmRoute = ndmRoute || strings.Contains(r, "198.18.0.0")
	}
	core := m.Core.Action == ExecutionEnsurePresent
	t.Logf("NDM interface %s (device %s); kernel zone %v; core zone %v; NDM route %v; core %v (%s); compat %v; NDM routes %q",
		wg.Interface, device, zone != nil, coreZone, ndmRoute, core, m.Core.Action, target.Keenetic.CompatibilityRouting, target.Keenetic.Routes)

	carried := ndmRoute || core && (coreZone || target.Keenetic.CompatibilityRouting)
	if zone != nil {
		eg := kernelEgress(t, m.Kernel.Plan, zone.EgressTag)
		t.Logf("kernel zone %s -> egress %s kind %s iface %q", zone.Name, eg.Tag, eg.Kind, eg.Iface)
		carried = carried || eg.Kind == pbr.EgressInterface && eg.Iface == device
	}
	if !carried {
		t.Fatal("a list sent to a plain WireGuard endpoint that KeeneticOS creates " +
			"natively is carried by no plane in fast or hybrid mode: no kernel zone through " + device +
			", no NDM static route (ListsViaIpset skips it), no core; its traffic leaves by the WAN")
	}
}
