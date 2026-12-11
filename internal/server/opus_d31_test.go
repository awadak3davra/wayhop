package server

import (
	"encoding/json"
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// D31: a plain WireGuard endpoint NDM creates natively (nwgN) beside a VLESS endpoint that makes a core
// run, in hybrid mode on KeeneticOS, through the real Apply entry point (materialize). The lead: the
// generator classifies with pbr.KernelIface, which is "" for an engine sing-box WireGuard, so the core
// could speak to the same peer with the same key as NDM's kernel tunnel, and carry the list twice.
//
// "fallback": the core runs only for the VLESS endpoint (native plan's SingboxFallback).
// "compat":   a domain rule to the VLESS forces the compatibility TUN, generated from the whole profile.
func TestOpusD31NativeWireGuardIsNotAlsoACoreWireGuard(t *testing.T) {
	for _, compat := range []bool{false, true} {
		name := "fallback"
		if compat {
			name = "compat"
		}
		t.Run(name, func(t *testing.T) { opusD31Case(t, compat) })
	}
}

func opusD31Case(t *testing.T, compat bool) {
	desired, facts, capture := keeneticKernelListTuple(t)
	desired.Config.RoutingMode = "hybrid"
	profile := desired.Profile
	wgEndpoint := opusD22WireGuardEndpoint("wg")
	profile.Endpoints = append(profile.Endpoints, wgEndpoint, model.Endpoint{
		ID: "vless", Name: "vless", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS,
		Server: "192.0.2.30", Port: 443, Enabled: true,
		Params: map[string]any{"uuid": "00000000-0000-4000-8000-000000000001"},
	})
	profile.RoutingLists = append(profile.RoutingLists, model.RoutingList{
		ID: "to-wg", Name: "to-wg", Enabled: true, Outbound: "wg", Manual: []string{"198.18.0.0/24"},
	})
	if compat {
		profile.Rules = append(profile.Rules, model.Rule{ID: "via-vless", Domain: []string{"example.com"}, Outbound: "vless"})
	}
	desired, err := newDesiredSnapshot(desired.Config, profile, 12)
	if err != nil {
		t.Fatal(err)
	}
	m := materializeKeeneticKernel(t, desired, facts, capture)
	if m.Native == nil || m.Kernel.Plan == nil {
		t.Fatalf("fixture: native %v, kernel plan %v", m.Native != nil, m.Kernel.Plan != nil)
	}
	target := m.Native.Delta.Reconcile.Target
	if target.Keenetic.CompatibilityRouting != compat {
		t.Fatalf("fixture: compatibility routing %v, want %v", target.Keenetic.CompatibilityRouting, compat)
	}
	if m.Core.Action != ExecutionEnsurePresent {
		t.Fatalf("fixture: no core runs (%s)", m.Core.Action)
	}
	wg := nativeDecision(t, target, "wg")
	device := keeneticKernelName(wg.Interface)
	if !strings.HasPrefix(wg.Interface, "Wireguard") || device == "" {
		t.Fatalf("fixture: the WireGuard endpoint is not created by NDM: %+v", wg)
	}

	// Kernel plan: the list rides a zone through nwgN.
	var zone *pbr.Zone
	for i := range m.Kernel.Plan.Zones {
		if strings.Contains(m.Kernel.Plan.Zones[i].Name, "to_wg") {
			zone = &m.Kernel.Plan.Zones[i]
		}
	}
	if zone == nil {
		t.Fatalf("kernel plan has no zone for the list: %+v", m.Kernel.Plan.Zones)
	}
	eg := kernelEgress(t, m.Kernel.Plan, zone.EgressTag)
	if eg.Kind != pbr.EgressInterface || eg.Iface != device {
		t.Fatalf("kernel zone egress %+v, want interface %s", eg, device)
	}

	// Core config: no WireGuard to the same peer, and the list's prefix is not a core rule.
	var cfg map[string]any
	if err := json.Unmarshal(m.Core.Config, &cfg); err != nil {
		t.Fatal(err)
	}
	raw := string(m.Core.Config)
	var wgObjects []string
	for _, key := range []string{"outbounds", "endpoints"} {
		list, _ := cfg[key].([]any)
		for _, item := range list {
			o, _ := item.(map[string]any)
			if o["type"] == "wireguard" || o["server"] == wgEndpoint.Server || o["tag"] == "wg" {
				b, _ := json.Marshal(o)
				wgObjects = append(wgObjects, key+": "+string(b))
			}
		}
	}
	t.Logf("NDM %s (device %s); kernel zone %s -> %s; core objects for wg: %q; list prefix in core: %v",
		wg.Interface, device, zone.Name, eg.Iface, wgObjects, strings.Contains(raw, "198.18.0.0/24"))
	for _, o := range wgObjects {
		if strings.Contains(o, `"type":"wireguard"`) || strings.Contains(o, wgEndpoint.Params["private_key"].(string)) {
			t.Fatalf("the core speaks WireGuard to the peer NDM's %s already holds (same key): %s", wg.Interface, o)
		}
		if !strings.Contains(o, `"bind_interface":"`+device+`"`) {
			t.Fatalf("the core's object for the NDM WireGuard does not egress through %s: %s", device, o)
		}
	}
	// The compatibility TUN is a full TUN (Options.Hybrid false): it routes every list itself, and the
	// list to the NDM AmneziaWG (KernelIface != "", untouched by 00a94389) is treated the same way. Both
	// planes then name the same device, so carrying the list twice is consistent, not a split. Without
	// compatibility routing the fallback core carries no list at all.
	inCore := strings.Contains(raw, "198.18.0.0/24")
	nativeInCore := strings.Contains(raw, "203.0.113.0/24")
	if inCore != compat || nativeInCore != compat {
		t.Fatalf("list in core %v, NDM AmneziaWG list in core %v; want both %v", inCore, nativeInCore, compat)
	}
	if compat && len(wgObjects) != 1 {
		t.Fatalf("compat: the core's list rule names %q, want one direct outbound bound to %s", wgObjects, device)
	}
}
