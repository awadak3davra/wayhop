package server

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// A restore keeps the entries no plane can match and names them per list; a clean profile names none.
func TestUnmatchableEntriesNamesThemPerList(t *testing.T) {
	p := model.Profile{RoutingLists: []model.RoutingList{
		{ID: "a", Name: "Streaming", Manual: []string{"netflix.com", "foo bar.example", "10.0.0.0/33"}},
		{ID: "b", Manual: []string{"192.0.2.0/24"}},
		{ID: "c", Manual: []string{"*.example.com"}},
	}}
	got := unmatchableEntries(p)
	want := []string{`Streaming: "foo bar.example", "10.0.0.0/33"`, `c: "*.example.com"`}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if len(unmatchableEntries(model.Profile{RoutingLists: []model.RoutingList{{ID: "x", Manual: []string{"example.com"}}}})) != 0 {
		t.Fatal("a clean list named")
	}
}

// A save's answer carries the kept unmatchable entries beside the list's own fields, and leaves the
// key out when there are none.
func TestSavedRevNamesUnmatchableOnlyWhenThereAreSome(t *testing.T) {
	b, err := json.Marshal(savedRev[model.RoutingList]{Object: model.RoutingList{ID: "a"}, Unmatchable: []string{`a: "x y"`}})
	if err != nil || !strings.Contains(string(b), `"unmatchable_entries":["a: \"x y\""]`) || !strings.Contains(string(b), `"id":"a"`) {
		t.Fatalf("with entries: %s %v", b, err)
	}
	b, _ = json.Marshal(savedRev[model.RoutingList]{Object: model.RoutingList{ID: "a"}})
	if strings.Contains(string(b), "unmatchable") {
		t.Fatalf("without entries: %s", b)
	}
}
