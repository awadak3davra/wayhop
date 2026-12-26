package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/netvpn"
	"wayhop/internal/platform"
)

// A connection on the router's own tunnel that this router does not have (deleted, switched off, or a
// backup from another router) stopped every Apply with an answer that named nothing, and Review was
// silent.
func TestReviewNamesARouterTunnelThatIsNotRunning(t *testing.T) {
	s := &Server{cfg: modeCfg("hybrid"), platformOf: func() platform.Platform { return platform.OpenWrt }}
	s.interfaceProbe = func(_ context.Context, name string) (executionInterfaceObservationV1, error) {
		switch name {
		case "awg0":
			return executionInterfaceObservationV1{Index: 7, AdminUp: true}, nil
		case "awg1":
			return executionInterfaceObservationV1{Index: 8}, nil
		}
		return executionInterfaceObservationV1{}, errors.New("no such device")
	}
	prof := model.Profile{Endpoints: []model.Endpoint{
		extEndpoint("up", "awg0", "", true), extEndpoint("switched-off", "awg1", "", true),
		extEndpoint("gone", "nwg0", "", true), extEndpoint("not-used", "nwg1", "", false),
	}}
	named := func() []string {
		var got []string
		for _, f := range s.endpointFindings(prof, platform.CapabilitySet{}) {
			if f.ID != "endpoint.external.missing" {
				continue
			}
			if f.Blocks != platform.BlocksApply {
				t.Errorf("%s: blocks %q: the Apply stops at it", f.Item, f.Blocks)
			}
			got = append(got, f.Item)
		}
		return got
	}
	if got := strings.Join(named(), " "); got != "switched-off gone" {
		t.Errorf("Review names %q, want the tunnel that is off and the one that is not there", got)
	}
	// On KeeneticOS a tunnel from an OpenWrt backup also lacks the identity NDM gives; "Repair adoption"
	// finds nothing to repair there, so only the missing tunnel is named.
	s.platformOf = func() platform.Platform { return platform.Keenetic }
	for _, f := range s.endpointFindings(prof, platform.CapabilitySet{}) {
		if f.Item == "gone" && f.ID != "endpoint.external.missing" {
			t.Errorf("a tunnel that is not there is also told: %s", f.ID)
		}
	}
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.cfg.Demo = true
	if got := named(); len(got) != 0 {
		t.Errorf("the demo asks its host about %q", got)
	}
}

// The same tunnel gone between Review and Apply: the answer names the connection and the interface.
func TestApplyCaptureNamesTheTunnelThatIsNotUp(t *testing.T) {
	desired, host := executionCaptureExternalTuple(t)
	_, err := captureExecutionHostFactsFrom(context.Background(), desired, host,
		func(context.Context, string) (executionInterfaceObservationV1, error) {
			return executionInterfaceObservationV1{}, errors.New("link disappeared")
		})
	if !errors.Is(err, errExecutionCaptureUnavailable) || !strings.Contains(err.Error(), `"external"`) ||
		!strings.Contains(err.Error(), "wg_existing") {
		t.Fatalf("error = %v", err)
	}
}

// A tunnel KeeneticOS made, in a backup restored on OpenWrt: the router is known not to have it, so the
// connection says so and offers another tunnel. Without the listing it read as merely not answering.
func TestAKeeneticTunnelIsGoneOnOpenWrt(t *testing.T) {
	e := extEndpoint("home", "nwg0", "KEY-A", true)
	e.Params["ndm_name"], e.Params["source"] = "Wireguard0", netvpn.SourceNDM
	for p, want := range map[platform.Platform]bool{platform.OpenWrt: true, platform.Keenetic: false} {
		s := &Server{platformOf: func() platform.Platform { return p }}
		s.discoverOf = func(context.Context) netvpn.Discovery { return netvpn.Discovery{} }
		got := missingAdoptedTunnels([]model.Endpoint{e}, s.discoverNative(context.Background()), nil)
		if (len(got) == 1 && got[0].Deleted) != want {
			t.Errorf("%s: missing = %+v, want it reported: %v", p, got, want)
		}
	}
}
