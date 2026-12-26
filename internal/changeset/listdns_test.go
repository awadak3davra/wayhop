package changeset

import (
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

func TestListDNSIsARowOfItsOwn(t *testing.T) {
	list := func(own bool) model.Profile {
		return model.Profile{RoutingLists: []model.RoutingList{{ID: "l", Name: "L", Enabled: true, Outbound: "direct", Manual: []string{"a.example"}, OwnDNS: own}}}
	}
	base, desired := list(false), list(true)
	cs := Diff("a", "b", base, desired, config.Config{}, config.Config{})
	const field = "Look up names through the list's exit"
	if !hasField(cs, field) || cs.Count() != 1 {
		t.Fatalf("changes = %+v", cs.Changes)
	}
	c := cs.Changes[0]
	got, _, err := Undo(base, desired, config.Config{}, config.Config{}, UndoRequest{Scope: ScopeField, ID: c.ID, ObjectType: c.ObjectType, Field: field})
	if err != nil {
		t.Fatal(err)
	}
	if got.RoutingLists[0].OwnDNS {
		t.Error("undo kept the tick")
	}
}
