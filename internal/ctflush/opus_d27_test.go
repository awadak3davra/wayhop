package ctflush

import (
	"testing"

	"wayhop/internal/pbr"
)

// OPUS-D27 #1: 9c5d1171 made a Keenetic flow whose exit changes stale ("the flow's NAT binding (and
// the fast NAT path) stays with the exit its first packet took"), but it names the exit by egress TAG.
// An Apply that keeps the tag and moves the device (an adopted endpoint re-captured on another
// interface, an NDM WireguardN re-created as another nwgN, a group whose members were replaced) keeps
// every flow: the table now routes out of nwg3 while the connection stays masqueraded to nwg0's
// address (or on the fast NAT path to nwg0), so it stalls until the app gives up. The nft plane
// (mark comparison) has the same gap.
func TestOpusD27SameTagNewDeviceIsStale(t *testing.T) {
	old := plan([]pbr.Egress{wan, {Tag: "awg1", Kind: pbr.EgressInterface, Iface: "nwg0", Mark: 0x20000}},
		pbr.Zone{Name: "b-ru", EgressTag: "awg1", Mark: 0x20000, V4: []string{"192.0.2.0/24"}})
	cur := plan([]pbr.Egress{wan, {Tag: "awg1", Kind: pbr.EgressInterface, Iface: "nwg3", Mark: 0x20000}},
		pbr.Zone{Name: "b-ru", EgressTag: "awg1", Mark: 0x20000, V4: []string{"192.0.2.0/24"}})
	if !Changed(old, cur) {
		t.Fatal("premise: a device change is a change")
	}
	e := entry("192.0.2.7", 0x20000)
	if !newDecider(old, cur, Options{Plane: PlaneIpset}).stale(e) {
		t.Error("ipset plane: flow bound to nwg0 kept after its exit moved to nwg3")
	}
	if !newDecider(old, cur, Options{}).stale(e) {
		t.Error("nft plane: flow bound to nwg0 kept after its exit moved to nwg3")
	}
}
