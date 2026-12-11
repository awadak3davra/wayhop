package store

import (
	"path/filepath"
	"slices"
	"testing"

	"wayhop/internal/model"
)

// Deleting a carrier path prunes it from the tunnels it carries; deleting the only one is refused, and
// the published profile's Carrier is never edited in place.
func TestDeleteEndpointPrunesCarrierPaths(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "p.json"))
	if err != nil {
		t.Fatal(err)
	}
	tun := func(id, iface, ip string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG,
			Owner: model.OwnerExternal, Params: map[string]any{"interface": iface, "endpoint_ip": ip}, Enabled: true}
	}
	for _, e := range []model.Endpoint{tun("ru1", "nwg0", "198.51.100.5"), tun("nl", "nwg1", "198.51.100.9")} {
		if err := s.UpsertEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	ca := tun("ca", "nwg20", "203.0.113.10")
	ca.Carrier = &model.Carrier{Paths: []string{"ru1", "nl"}, Direct: true}
	if err := s.UpsertEndpoint(ca); err != nil {
		t.Fatal(err)
	}
	p0 := s.Profile()
	before := p0.EndpointByID("ca").Carrier
	if err := s.DeleteEndpoint("ru1"); err != nil {
		t.Fatalf("delete of one of two paths: %v", err)
	}
	p1 := s.Profile()
	if got := p1.EndpointByID("ca").Carrier.Paths; !slices.Equal(got, []string{"nl"}) {
		t.Fatalf("paths after delete = %v, want [nl]", got)
	}
	if !slices.Equal(before.Paths, []string{"ru1", "nl"}) {
		t.Fatalf("published carrier edited in place: %v", before.Paths)
	}
	if err := s.DeleteEndpoint("nl"); err == nil {
		t.Fatal("deleting the only carrier path must be refused")
	}
}
