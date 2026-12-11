package changeset

import (
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// A group renamed and nothing else (manual use: "ru_cascade" -> "Россия") is harmless: the name
// reaches no generated config, so the review must not warn of a restart or a drop.
func TestGroupRenameIsHarmless(t *testing.T) {
	prof := func(name string) model.Profile {
		return model.Profile{
			Endpoints: []model.Endpoint{ep("a", "A"), ep("b", "B")},
			Groups:    []model.Group{{ID: "g1", Name: name, Type: model.GroupFallback, Members: []string{"a", "b"}}},
		}
	}
	cs := Diff("", "", prof("ru_cascade"), prof("Россия"), config.Config{}, config.Config{})
	row := find(t, cs, "g1", "Name")
	if len(cs.Changes) != 1 || row.RequiresServiceRestart || row.MayInterrupt || cs.MayInterrupt() || anyRestart(cs) {
		t.Fatalf("rename flagged: %+v", cs.Changes)
	}
	// A member change beside it still warns.
	d := prof("Россия")
	d.Groups[0].Members = []string{"b", "a"}
	cs = Diff("", "", prof("ru_cascade"), d, config.Config{}, config.Config{})
	if !cs.MayInterrupt() || !anyRestart(cs) {
		t.Fatal("a member change no longer warns")
	}
}

func anyRestart(cs ChangeSet) bool {
	for _, c := range cs.Changes {
		if c.RequiresServiceRestart {
			return true
		}
	}
	return false
}
