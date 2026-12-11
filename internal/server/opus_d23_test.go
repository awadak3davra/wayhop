package server

import (
	"errors"
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/platform"
)

// D23: callers that decide "this endpoint has a kernel link, and it is X" from pbr.KernelIface, which
// knows nothing of the devices NDM gives the tunnels it creates. Apply compiles with those devices
// (pbr.KernelDevice, 00a94389), so on KeeneticOS each of these disagrees with the installed plan.
//
// They failed before the fix; the helper below is kept as a no-op marker.

func opusD23Skip(t *testing.T, why string) {
	t.Helper()
}

// opusD23Server is a KeeneticOS router whose applied native plan has NDM create two plain WireGuard
// endpoints (wga on nwg4, wgb on nwg5, what an imported .conf becomes) and one AmneziaWG endpoint
// (awgn on nwg6). appliedKernelDevices names all three.
func opusD23Server(t *testing.T, mutate func(*model.Profile)) (*Server, model.Profile) {
	t.Helper()
	wga, wgb := opusD22WireGuardEndpoint("wga"), opusD22WireGuardEndpoint("wgb")
	wgb.Server = "198.51.100.45"
	awgn := executionAWGEndpoint("awgn")
	awgn.Server = "198.51.100.46"
	p := model.Profile{Endpoints: []model.Endpoint{wga, wgb, awgn}}
	if mutate != nil {
		mutate(&p)
	}
	s := bindTestServer(t, p, "")
	s.platformOf = func() platform.Platform { return platform.Keenetic }
	withAppliedNativeTarget(s, &nativeplan.Plan{Platform: platform.Keenetic, Decisions: []nativeplan.EndpointDecision{
		{EndpointID: "wga", Protocol: model.ProtoWireGuard, Path: nativeplan.PathNativeCreate, Interface: "Wireguard4"},
		{EndpointID: "wgb", Protocol: model.ProtoWireGuard, Path: nativeplan.PathNativeCreate, Interface: "Wireguard5"},
		{EndpointID: "awgn", Protocol: model.ProtoAmneziaWG, Path: nativeplan.PathNativeCreate, Interface: "Wireguard6"},
	}})
	got := s.appliedKernelDevices()
	if got["wga"] != "nwg4" || got["wgb"] != "nwg5" || got["awgn"] != "nwg6" {
		t.Fatalf("fixture: applied devices %v", got)
	}
	if s.kernelDeviceOf(&p.Endpoints[0]) != "nwg4" {
		t.Fatalf("fixture: kernelDeviceOf(wga) = %q, want nwg4 (00a94389)", s.kernelDeviceOf(&p.Endpoints[0]))
	}
	return s, p
}

// Fastest mode, pin: listfastest.go fastestPinnable uses pbr.KernelIface. The list's table runs through
// nwg4/nwg5 (Apply compiles ListEgresses with the devices), yet the panel refuses a pin to either and
// marks both "no link" in the summary; kernelLinkedEndpoints (GET /api/lists/fastest "linked") omits them.
func TestOpusD23FastestPinRefusesNDMWireGuard(t *testing.T) {
	opusD23Skip(t, "fastestPinnable/kernelLinkedEndpoints use KernelIface: a plain WireGuard NDM creates cannot be pinned and shows NoLink")
	s, p := opusD23Server(t, nil)
	if !s.fastestPinnable(&p, "wga") {
		t.Error("fastestPinnable(wga) = false, though the applied plan routes it through nwg4: POST /fastest/pin answers 400")
	}
	linked := strings.Join(kernelLinkedEndpoints(&p, false, s.appliedKernelDevices()), ",")
	if !strings.Contains(linked, "wga") || !strings.Contains(linked, "awgn") {
		t.Errorf("kernelLinkedEndpoints = %q: the page hides the fastest controls for wga", linked)
	}
}

// Fastest mode, Review: fastestFindings splits candidates with kernelLinkedCandidates (KernelIface), so a
// list choosing between two NDM-created WireGuards gets "fewer than two tunnels with an interface ...
// run inside the proxy core", while Apply builds the list's own egress over nwg4 and nwg5.
func TestOpusD23FastestReviewSaysNoLink(t *testing.T) {
	opusD23Skip(t, "kernelLinkedCandidates ignores devices: Review says fastest_no_link for two NDM WireGuards Apply does switch between")
	s, p := opusD23Server(t, func(p *model.Profile) {
		p.RoutingLists = []model.RoutingList{{ID: "l", Name: "l", Enabled: true, Outbound: "wga",
			Candidates: []string{"wga", "wgb"}, Manual: []string{"203.0.113.0/24"},
			Fastest: &model.FastestPolicy{Enabled: true}}}
	})
	s.cfg.RoutingMode = "fast"
	for _, f := range s.fastestFindings(&p) {
		if f.ID == "routing_list.fastest_no_link" {
			t.Errorf("Review: %s: %s", f.ID, f.Detail)
		}
	}
}

// List feeds: listfeedbind.go feedIface/groupFeedPath use KernelIface. A feed whose download_via is an
// NDM-created WireGuard is not bound to the tunnel: it goes out by the provider's path (the case the file
// says must never happen for a tunnel). An NDM-created AmneziaWG is bound to the derived name, which
// does not exist on KeeneticOS, so every refresh through it fails.
func TestOpusD23FeedNotBoundToNDMTunnel(t *testing.T) {
	opusD23Skip(t, "feedIface ignores devices: feed via an NDM WireGuard leaves by the WAN; via an NDM AmneziaWG binds a missing device")
	s, _ := opusD23Server(t, func(p *model.Profile) {
		p.Groups = []model.Group{{ID: "g", Name: "g", Members: []string{"wga"}}}
	})
	if iface, err := s.feedIface("wga"); iface != "nwg4" || err != nil {
		t.Errorf("feedIface(wga) = %q, %v; want nwg4 (\"\" is the provider's path)", iface, err)
	}
	if iface, err := s.feedIface("awgn"); iface != "nwg6" || err != nil {
		t.Errorf("feedIface(awgn) = %q, %v; want nwg6", iface, err)
	}
	// No member measured alive: a group of tunnels must fail closed, not fall to the provider's path.
	if iface, err := s.feedIface("g"); !errors.Is(err, errFeedPathDown) {
		t.Errorf("feedIface(group of wga, none alive) = %q, %v; want errFeedPathDown", iface, err)
	}
}

// DNS chain (KeeneticOS dnsmasq): chainVias/expandChainRows/chainViewOf use KernelIface. An NDM-created
// WireGuard is not offered and is refused as "has no network link"; an NDM-created AmneziaWG writes
// server=IP@<derived awg name>, a device that does not exist (the row shows LinkAbsent, lookups fail).
func TestOpusD23DNSChainMissesNDMTunnels(t *testing.T) {
	opusD23Skip(t, "dnschain ignores devices: NDM WireGuard not offered/refused, NDM AmneziaWG bound to a missing derived device")
	s, p := opusD23Server(t, nil)
	vias := map[string]string{}
	for _, v := range chainVias(&p, s.appliedKernelDevices()) {
		vias[v.ID] = strings.Join(v.Ifaces, ",")
	}
	if vias["wga"] != "nwg4" || vias["awgn"] != "nwg6" {
		t.Errorf("chainVias = %v; want wga on nwg4 and awgn on nwg6", vias)
	}
	rows, err := expandChainRows(&p, []chainRowReq{{Address: "9.9.9.9", Via: "wga"}}, s.appliedKernelDevices())
	if err != nil || len(rows) != 1 || rows[0].Iface != "nwg4" {
		t.Errorf("row via wga: %+v, %v; want server=9.9.9.9@nwg4", rows, err)
	}
	rows, err = expandChainRows(&p, []chainRowReq{{Address: "9.9.9.9", Via: "awgn"}}, s.appliedKernelDevices())
	if err != nil || len(rows) != 1 || rows[0].Iface != "nwg6" {
		t.Errorf("row via awgn: %+v, %v; want server=9.9.9.9@nwg6", rows, err)
	}
}
