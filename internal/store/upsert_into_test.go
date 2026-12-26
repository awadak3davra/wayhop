package store

import (
	"testing"

	"wayhop/internal/model"
)

// A connection put back by Undo goes where it stood. Appended, the saved profile differed from the
// applied one only in the order of its connections, which the change list does not show: the panel
// said "awaiting apply" with nothing to review or discard until a needless Apply.
func TestUpsertEndpointInto_PutsANewEndpointAtItsPlace(t *testing.T) {
	st, _ := storemodelconfig_newStore(t)
	ep := func(id string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS,
			Server: "198.51.100.1", Port: 443, Enabled: true, Params: map[string]any{"uuid": "u-" + id}}
	}
	for _, id := range []string{"a", "c"} {
		if err := st.UpsertEndpoint(ep(id)); err != nil {
			t.Fatal(err)
		}
	}
	order := func() string {
		s := ""
		for _, e := range st.Profile().Endpoints {
			s += e.ID
		}
		return s
	}
	if _, err := st.UpsertEndpointInto(ep("b"), AnyRev, 1); err != nil {
		t.Fatal(err)
	}
	if got := order(); got != "abc" {
		t.Fatalf("inserted at 1: %q, want abc", got)
	}
	// An existing one keeps its place whatever pos says; past the end or negative appends.
	if _, err := st.UpsertEndpointInto(ep("c"), AnyRev, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertEndpointInto(ep("d"), AnyRev, 99); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertEndpointInto(ep("e"), AnyRev, -1); err != nil {
		t.Fatal(err)
	}
	if got := order(); got != "abcde" {
		t.Fatalf("order: %q, want abcde", got)
	}
}
