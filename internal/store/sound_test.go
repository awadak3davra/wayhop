package store

import (
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/model"
)

func soundEndpoint(id string) model.Endpoint {
	return model.Endpoint{ID: id, Name: id, Engine: model.EngineSingBox, Protocol: model.ProtoTrojan, Server: "a.example", Port: 443,
		Enabled: true, Params: map[string]any{"password": "p"}, TLS: &model.TLS{Enabled: true}}
}

// What no later save completes is refused with the save that brings it. The store kept it: every Apply
// was then blocked, and the backup of that profile was refused by the router it was made on.
func TestASaveNothingCanCompleteIsRefused(t *testing.T) {
	list := func(id string) model.RoutingList {
		return model.RoutingList{ID: id, Name: "L", Manual: []string{"b.example"}, Outbound: "a", Enabled: true}
	}
	off := func(change func(*model.Endpoint)) func(*Store) error {
		return func(s *Store) error {
			e := soundEndpoint("b")
			e.Enabled = false
			change(&e)
			return s.UpsertEndpoint(e)
		}
	}
	open := func(t *testing.T) *Store {
		s, err := Open(filepath.Join(t.TempDir(), "profile.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertEndpoint(soundEndpoint("a")); err != nil {
			t.Fatal(err)
		}
		return s
	}
	for name, c := range map[string]struct {
		write func(*Store) error
		says  string
	}{
		"a list under a connection's id":  {func(s *Store) error { return s.UpsertRoutingList(list("a")) }, "already used by"},
		"a list without an id":            {func(s *Store) error { return s.UpsertRoutingList(list("")) }, ""},
		"a connection without an id":      {off(func(e *model.Endpoint) { e.ID = "" }), ""},
		"an id that is a path":            {off(func(e *model.Endpoint) { e.ID = "../b" }), "invalid id"},
		"a port no connection has":        {off(func(e *model.Endpoint) { e.Port = 70000 }), "out of range"},
		"a connection without a protocol": {off(func(e *model.Endpoint) { e.Protocol = "" }), "empty protocol"},
		"a rule that matches nothing":     {func(s *Store) error { return s.UpsertRule(model.Rule{ID: "r", Outbound: "a"}) }, "no match condition"},
		"a group and a connection, one id": {func(s *Store) error {
			return s.UpsertGroup(model.Group{ID: "a", Name: "G", Type: model.GroupURLTest, Members: []string{"a"}})
		}, "already used by"},
	} {
		s := open(t)
		gen := s.Gen()
		if err := c.write(s); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: err = %v, want one that says %q", name, err, c.says)
		}
		if p := s.Profile(); s.Gen() != gen || len(p.Endpoints) != 1 || len(p.RoutingLists)+len(p.Rules)+len(p.Groups) != 0 {
			t.Errorf("%s: something of it was stored", name)
		}
	}

	// A draft is not that: its other half comes with the next save.
	s := open(t)
	for name, err := range map[string]error{
		"a group before its members":    s.UpsertGroup(model.Group{ID: "g", Name: "G", Type: model.GroupURLTest}),
		"a list before its exit is set": s.UpsertRoutingList(func() model.RoutingList { l := list("l"); l.Outbound = "later"; return l }()),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// And a profile an older version left broken stays repairable, one save at a time.
	s = open(t)
	p := s.Profile()
	p.RoutingLists = []model.RoutingList{list("a")}
	p.Rules = []model.Rule{{ID: "r", Outbound: "a"}}
	if err := s.PutBack(p); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertRule(model.Rule{ID: "r", Domain: []string{"c.example"}, Outbound: "a"}); err != nil {
		t.Errorf("a repair of one of two faults: %v", err)
	}
	if err := s.UpsertGroup(model.Group{ID: "g", Name: "G", Type: model.GroupURLTest, Members: []string{"a"}}); err != nil {
		t.Errorf("a save that has nothing to do with the fault: %v", err)
	}
}

// Restore takes back what the store could have held, whatever the profile it replaces was like.
func TestRestoreTakesASwitchedOffExit(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	off := soundEndpoint("a")
	off.Enabled, off.Import = false, "clash"
	wg := model.Endpoint{ID: "w", Name: "w", Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard, Server: "new.example", Port: 51820,
		Params: map[string]any{"peers": []any{map[string]any{"server": "old.example", "port": 1}}}}
	p := model.Profile{Endpoints: []model.Endpoint{off, soundEndpoint("b"), wg}, Groups: []model.Group{{ID: "g", Name: "G", Type: model.GroupURLTest, Members: []string{"a"}}},
		RoutingLists: []model.RoutingList{{ID: "l", Name: "L", Manual: []string{"b.example"}, Outbound: "g", Enabled: true}}}
	if err := s.Restore(p); err != nil {
		t.Fatalf("a backup with a member that is switched off: %v", err)
	}
	got := s.Profile()
	if got.Endpoints[0].Enabled || got.Endpoints[0].Import != "" || got.RoutingLists[0].Outbound != "g" {
		t.Errorf("stored %+v, list to %q", got.Endpoints[0], got.RoutingLists[0].Outbound)
	}
	if peer := got.Endpoints[2].Params["peers"].([]any)[0].(map[string]any); peer["server"] != "new.example" {
		t.Errorf("the tunnel's first peer = %v, want the server the connection names", peer)
	}
	p.Endpoints[0].Name = "changed after"
	if s.Profile().Endpoints[0].Name != "a" {
		t.Error("the stored profile shares memory with the caller's")
	}
	if err := s.Restore(model.Profile{Endpoints: []model.Endpoint{{ID: "../x"}}}); err == nil || len(s.Profile().Endpoints) != 3 {
		t.Errorf("a broken backup: err = %v, %d connections", err, len(s.Profile().Endpoints))
	}
}
