package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/netvpn"
	"wayhop/internal/platform"
)

// ownedNDMRevision is an applied revision whose Keenetic native plan created the named interfaces.
func ownedNDMRevision(rev string, names ...string) *appliedRevision {
	blocks := make([][]string, 0, len(names))
	for _, name := range names {
		blocks = append(blocks, []string{"interface " + name, "description WayHop " + name, "up"})
	}
	return &appliedRevision{Rev: rev, At: 1, Materialization: executionMaterializationV1{
		SchemaVersion: ExecutionSnapshotSchemaV1,
		Native: &executionNativeMaterializationV1{Delta: executionNativeDeltaV1{
			SchemaVersion: executionNativeDeltaSchemaV1,
			Reconcile: nativeplan.Reconciliation{Platform: platform.Keenetic, Target: &nativeplan.Plan{
				Platform: platform.Keenetic, Keenetic: &keenetic.Plan{Interfaces: blocks},
			}},
		}},
	}}
}

// ownedDiscoverServer is a server whose apply record says WayHop created Wireguard10 (committed),
// Wireguard11 (an open Test window) and Wireguard12 (a Test state left over by switching routing
// off), and whose discovery sees those beside the router's own Wireguard0.
func ownedDiscoverServer(t *testing.T, profile model.Profile, vpns ...netvpn.DiscoveredVPN) *Server {
	t.Helper()
	s := desiredSnapshotServer(t, profile)
	s.applyState.loaded = true
	s.applyState.rec = applyStateRecord{
		Schema: applyStateSchema, Acks: map[string]int64{},
		Committed:  ownedNDMRevision("c", "Wireguard10"),
		Live:       ownedNDMRevision("l", "Wireguard10", "Wireguard11"),
		RoutingOff: &routingOffRecord{At: 1, By: "test", Leftover: ownedNDMRevision("o", "Wireguard12")},
	}
	s.discoverOf = func(context.Context) netvpn.Discovery {
		return netvpn.Discovery{NDM: true, VPNs: vpns}
	}
	return s
}

func discoverIfaces(t *testing.T, s *Server) ([]string, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.handleVPNDiscover(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/discover", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("discover: status %d (%s)", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("discover body: %v", err)
	}
	var ifaces []string
	rows, _ := body["vpns"].([]any)
	for _, row := range rows {
		ifaces = append(ifaces, row.(map[string]any)["iface"].(string))
	}
	return ifaces, body
}

func adoptIface(s *Server, iface string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.handleVPNAdopt(rec, httptest.NewRequest(http.MethodPost, "/api/vpn/adopt", strings.NewReader(`{"iface":"`+iface+`"}`)))
	return rec
}

// The NDM interfaces WayHop's Keenetic backend created for its own endpoints are neither offered on
// the Connections page nor adoptable as external exits (that would route an exit through WayHop's
// own copy of it), while a tunnel the router's owner created is offered and adopted as before.
func TestVPNDiscoverSkipsWayHopCreatedNDMInterfaces(t *testing.T) {
	s := ownedDiscoverServer(t, model.Profile{},
		ndmTunnel("0", "WG_A", "KEY0"),
		ndmTunnel("10", "WayHop exit", "KEY10"),
		ndmTunnel("11", "WayHop test", "KEY11"),
		ndmTunnel("12", "WayHop leftover", "KEY12"),
		// Seen only in a wg dump, as when the NDM listing could not be read: still WayHop's.
		netvpn.DiscoveredVPN{Iface: "nwg10", Type: "wireguard", PublicKey: "KEY10", Source: netvpn.SourceRuntime},
	)

	ifaces, _ := discoverIfaces(t, s)
	if len(ifaces) != 1 || ifaces[0] != "nwg0" {
		t.Fatalf("listed %v, want only the router's own nwg0", ifaces)
	}

	for _, iface := range []string{"nwg10", "nwg11", "nwg12"} {
		if rec := adoptIface(s, iface); rec.Code != http.StatusConflict {
			t.Errorf("adopt %s: status %d (%s), want 409", iface, rec.Code, rec.Body.String())
		}
	}
	if n := len(s.store.Profile().Endpoints); n != 0 {
		t.Fatalf("a refused adoption stored %d endpoint(s)", n)
	}

	if rec := adoptIface(s, "nwg0"); rec.Code != http.StatusOK {
		t.Fatalf("adopt nwg0: status %d (%s)", rec.Code, rec.Body.String())
	}
	if _, ok := endpointByID(s.store.Profile(), "external-nwg0"); !ok {
		t.Fatalf("the router's own tunnel was not adopted: %+v", s.store.Profile().Endpoints)
	}
}

// The sync still sees WayHop's own interfaces: an endpoint adopted from one before this filter
// existed is not reported deleted, since the tunnel is still on the router.
func TestVPNDiscoverSyncStillSeesWayHopCreatedNDMInterfaces(t *testing.T) {
	adopted := endpointFromDiscovered(ndmTunnel("10", "WayHop exit", "KEY10"))
	s := ownedDiscoverServer(t, model.Profile{Endpoints: []model.Endpoint{adopted}},
		ndmTunnel("0", "WG_A", "KEY0"),
		ndmTunnel("10", "WayHop exit", "KEY10"),
	)
	ifaces, body := discoverIfaces(t, s)
	if len(ifaces) != 1 || ifaces[0] != "nwg0" {
		t.Fatalf("listed %v, want only nwg0", ifaces)
	}
	if body["missing"] != nil || body["removed"] != nil {
		t.Fatalf("a WayHop-created tunnel still on the router was reported gone: missing=%v removed=%v", body["missing"], body["removed"])
	}
	if _, ok := endpointByID(s.store.Profile(), adopted.ID); !ok {
		t.Fatal("the endpoint on a WayHop-created tunnel was pruned")
	}
}

// Without an apply record nothing is WayHop's, so nothing is hidden.
func TestWithoutWayHopNDMKeepsEverythingWhenNothingIsOwned(t *testing.T) {
	vpns := []netvpn.DiscoveredVPN{ndmTunnel("10", "", "K"), {Iface: "nwg11", Source: netvpn.SourceRuntime}}
	if got := withoutWayHopNDM(vpns, map[string]bool{}); len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	// A router tunnel the operator named by hand keeps its NDM name as the deciding identity.
	hand := netvpn.DiscoveredVPN{Iface: "nwg10", NDMName: "Wireguard3", Source: netvpn.SourceNDM}
	if wayhopNDMTunnel(hand, map[string]bool{"Wireguard10": true}) {
		t.Fatal("a tunnel with another NDM name was taken for WayHop's Wireguard10")
	}
}
