package store

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
)

func carrierStore(t *testing.T, paths ...string) *Store {
	t.Helper()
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
	ca.Carrier = &model.Carrier{Paths: paths, Direct: true}
	if err := s.UpsertEndpoint(ca); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertRoutingList(model.RoutingList{ID: "l", Name: "l", Outbound: "ru1", Enabled: true, Manual: []string{"x.example"}}); err != nil {
		t.Fatal(err)
	}
	return s
}

// The plain delete pruned the deleted endpoint from the carriers of the tunnels it carried. The two
// other ways of deleting one, with the dependents moved or parked, did not: the carrier kept naming
// an endpoint that was gone, and every later Apply failed on it.
func TestEveryEndpointDeletePrunesCarrierPaths(t *testing.T) {
	for name, del := range map[string]func(*Store) error{
		"moving the dependents":  func(s *Store) error { return s.DeleteEndpointReplacing("ru1", "nl") },
		"parking the dependents": func(s *Store) error { return s.DetachEndpointDependents("ru1") },
	} {
		s := carrierStore(t, "ru1", "nl")
		p0 := s.Profile()
		before := p0.EndpointByID("ca").Carrier
		if err := del(s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		p := s.Profile()
		if got := p.EndpointByID("ca").Carrier.Paths; !slices.Equal(got, []string{"nl"}) {
			t.Errorf("%s: carrier paths %v, want [nl]", name, got)
		}
		if err := p.Validate(); err != nil {
			t.Errorf("%s: the stored profile fails validation, so every Apply does: %v", name, err)
		}
		if !slices.Equal(before.Paths, []string{"ru1", "nl"}) {
			t.Errorf("%s: the published carrier was edited in place: %v", name, before.Paths)
		}

		// The only path: refused, as the plain delete refuses it, and nothing is changed.
		s = carrierStore(t, "ru1")
		err := del(s)
		if err == nil || !strings.Contains(err.Error(), "only carrier path") {
			t.Errorf("%s, the tunnel's only path: %v, want a refusal naming the carrier", name, err)
		}
		if p := s.Profile(); p.EndpointByID("ru1") == nil || p.RoutingListByID("l").Outbound != "ru1" {
			t.Errorf("%s: a refused delete changed the profile", name)
		}
	}
}

// PutBack is the way back for a restore that failed part-way. Replace refuses a profile holding an
// unfinished draft, which every write had accepted: the previous profile could not be put back and
// was nowhere any more.
func TestPutBack_ReturnsAProfileReplaceWouldRefuse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	storemodelconfig_seedEndpoint(t, s, "e1")
	if err := s.UpsertGroup(model.Group{ID: "g", Name: "being built", Type: model.GroupURLTest}); err != nil {
		t.Fatalf("a group with no members yet is a draft the store takes: %v", err)
	}
	before := s.Profile()
	if before.Validate() == nil {
		t.Fatal("the draft validates: this test needs a profile Replace refuses")
	}
	if err := s.Replace(model.Profile{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Replace(before); err == nil {
		t.Fatal("Replace took the draft back: the way back no longer needs PutBack, drop this test's premise")
	}
	gen := s.Gen()
	if err := s.PutBack(before); err != nil {
		t.Fatalf("PutBack: %v", err)
	}
	if p := s.Profile(); p.EndpointByID("e1") == nil || p.GroupByID("g") == nil || s.Gen() == gen {
		t.Fatalf("after PutBack: endpoints %d groups %d, generation moved %v", len(p.Endpoints), len(p.Groups), s.Gen() != gen)
	}
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if p := again.Profile(); p.EndpointByID("e1") == nil || p.GroupByID("g") == nil {
		t.Fatal("the profile put back is not on disk")
	}
}
