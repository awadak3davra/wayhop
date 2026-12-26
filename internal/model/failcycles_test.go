package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// A group's fail_cycles: 0 (unset) is the default and leaves the JSON as it was; 1..10 are valid.
func TestGroupFailCycles(t *testing.T) {
	prof := func(n int) Profile {
		g := Group{ID: "g", Name: "G", Type: GroupURLTest, Members: []string{"a"}}
		if n != 0 {
			g.Test = &Health{FailCycles: n}
		}
		return Profile{Endpoints: []Endpoint{{ID: "a", Name: "a", Enabled: true, Engine: EngineExternal,
			Params: map[string]any{"interface": "nwg1"}}}, Groups: []Group{g}}
	}
	for n, ok := range map[int]bool{0: true, 1: true, 3: true, MaxFailCycles: true, -1: false, MaxFailCycles + 1: false} {
		p := prof(n)
		if err := p.Validate(); (err == nil) != ok {
			t.Errorf("fail_cycles %d: %v", n, err)
		}
	}
	// QA-260: the tolerance fits sing-box's uint16.
	for tol, ok := range map[int]bool{0: true, 50: true, MaxTolerance: true, -1: false, MaxTolerance + 1: false, 100000: false} {
		p := prof(1)
		p.Groups[0].Test.Tolerance = tol
		if err := p.Validate(); (err == nil) != ok {
			t.Errorf("tolerance %d: %v", tol, err)
		}
	}
	b, _ := json.Marshal(Health{URL: "http://x/", Tolerance: 50})
	if strings.Contains(string(b), "fail_cycles") {
		t.Fatalf("unset fail_cycles serialised: %s", b)
	}
	b, _ = json.Marshal(Health{FailCycles: 4})
	if string(b) != `{"fail_cycles":4}` {
		t.Fatalf("%s", b)
	}
}
