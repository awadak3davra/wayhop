package server

import (
	"slices"
	"testing"

	"wayhop/internal/keenetic"
	"wayhop/internal/nativeplan"
	"wayhop/internal/netvpn"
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

// The same on OpenWrt: the Apply that made or changed a tunnel recorded the router as it was before. Every
// start after it asked for an Apply that changes nothing, and every automatic list update was held.
func TestATunnelAppliedIsNotAChangeOfTheOpenWrtPlan(t *testing.T) {
	tunnel := func(key string) netvpn.AWGInterface {
		return netvpn.AWGInterface{Name: "wr_a", Proto: netvpn.ProtoAmneziaWG, PrivateKey: key, Addresses: []string{"10.44.0.2/32"},
			Obfuscation: map[string]string{"jc": "4"}, Peers: []netvpn.AWGPeer{{PublicKey: "peer", EndpointHost: "vpn.example",
				EndpointPort: 51820, AllowedIPs: []string{"0.0.0.0/0"}}}}
	}
	plan := func(path nativeplan.Path, key, zone, network, firewall string) *nativeplan.Plan {
		p, err := netvpn.BuildPlanFor(tunnel(key), netvpn.RouterProtos{"amneziawg": true}, zone, network, firewall)
		if err != nil {
			t.Fatal(err)
		}
		return &nativeplan.Plan{Decisions: []nativeplan.EndpointDecision{{EndpointID: "a", Path: path, Interface: "wr_a", Capability: string(path)}},
			OpenWrt: []netvpn.Plan{p}, OpenWrtBindings: []netvpn.DeviceBinding{{Device: "awgx", Zone: zone, ZoneRef: "@zone[0]", Commands: p.Commit}}}
	}
	const (
		zones = "firewall.@zone[0]=zone\nfirewall.@zone[0].name='wan'\nfirewall.@zone[1]=zone\nfirewall.@zone[1].name='vpn'\n"
		there = "network.wr_a=interface\nnetwork.wr_a.proto='amneziawg'\nnetwork.wr_a.private_key='old'\n" +
			"network.wr_a.addresses='10.44.0.9/32'\nnetwork.wr_a_peer1=amneziawg_wr_a\nnetwork.wr_a_peer1.public_key='peer'\n"
		in = zones + "firewall.@zone[1].network='wr_a'\n"
	)
	later := plan(nativeplan.PathNativeUpdate, "key", "vpn", there, in)
	for name, first := range map[string]*nativeplan.Plan{
		"made":                    plan(nativeplan.PathNativeCreate, "key", "vpn", "", zones),
		"changed":                 plan(nativeplan.PathNativeUpdate, "key", "vpn", there, in),
		"taken from another zone": plan(nativeplan.PathNativeUpdate, "key", "vpn", there, zones+"firewall.@zone[0].network='wr_a'\n"),
	} {
		later.OpenWrtBindings[0].ZoneRef = "@zone[1]"
		if diff := nativeTargetDiff(first, later); len(diff) != 0 {
			t.Errorf("%s: the same tunnel read as a change in %v", name, diff)
		}
	}
	for name, other := range map[string]*nativeplan.Plan{
		"key":  plan(nativeplan.PathNativeUpdate, "other", "vpn", there, in),
		"zone": plan(nativeplan.PathNativeUpdate, "key", "wan", there, in),
	} {
		if diff := nativeTargetDiff(later, other); !slices.Contains(diff, "OpenWrt") {
			t.Errorf("another %s passed as the same: %v", name, diff)
		}
	}
	more := plan(nativeplan.PathNativeUpdate, "key", "vpn", there, in)
	more.OpenWrt[0].Commands = append(more.OpenWrt[0].Commands, "uci set network.wr_a.fwmark='1'")
	if diff := nativeTargetDiff(later, more); !slices.Contains(diff, "OpenWrt") {
		t.Errorf("a build that writes one option more passed as the same: %v", diff)
	}
	if len(later.OpenWrt[0].Commit) == 0 || later.OpenWrtBindings[0].ZoneRef == "" {
		t.Error("the comparison changed the plan it was given")
	}
}
