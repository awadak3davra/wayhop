package changeset

import (
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// A carrier set, changed or removed is a "Carrier" row, and undoing it restores the baseline's.
func TestCarrierReviewRow(t *testing.T) {
	prof := func(c *model.Carrier) model.Profile {
		return model.Profile{Endpoints: []model.Endpoint{ep("a", "A", func(e *model.Endpoint) { e.Carrier = c })}}
	}
	on := &model.Carrier{Paths: []string{"ru1", "nl"}, Direct: true}
	for _, c := range []struct {
		name          string
		base, desired *model.Carrier
		before, after string
	}{
		{"set", nil, on, "off", "via ru1 > nl, direct last"},
		{"changed", on, &model.Carrier{Paths: []string{"nl"}, Probe: "10.0.0.1", Retry: 600}, "via ru1 > nl, direct last",
			"via nl, never direct, probe 10.0.0.1, retry 600 s"},
		{"removed", on, nil, "via ru1 > nl, direct last", "off"},
	} {
		base, desired := prof(c.base), prof(c.desired)
		cs := Diff("", "", base, desired, config.Config{}, config.Config{})
		row := find(t, cs, "a", "Carrier")
		if row.Before != c.before || row.After != c.after || len(cs.Changes) != 1 {
			t.Fatalf("%s: row %+v (all %+v)", c.name, row, cs.Changes)
		}
		undone, _, err := Undo(base, desired, config.Config{}, config.Config{}, reqFor(row))
		if err != nil {
			t.Fatalf("%s: undo: %v", c.name, err)
		}
		if !sameJSON(undone.Endpoints[0].Carrier, c.base) {
			t.Errorf("%s: undo left %+v, want %+v", c.name, undone.Endpoints[0].Carrier, c.base)
		}
	}
}
