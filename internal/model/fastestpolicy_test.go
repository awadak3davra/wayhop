package model

import "testing"

// The routing-list write asks FastestPolicyProblem of a changed policy: the store keeps invalid
// drafts, so a bad dwell or threshold was saved and only failed the next Apply.
func TestFastestPolicyProblem(t *testing.T) {
	list := func(f *FastestPolicy) RoutingList { return RoutingList{ID: "l", Fastest: f} }
	for name, f := range map[string]*FastestPolicy{
		"negative dwell":  {Enabled: true, MinDwellSec: -1},
		"dwell past 24h":  {Enabled: true, MinDwellSec: 86401},
		"negative ms":     {Enabled: true, SwitchDeltaMs: -1},
		"pct past 500":    {Enabled: true, SwitchDeltaPct: 501},
		"short interval":  {Enabled: true, IntervalSec: 5},
		"unknown mode":    {Enabled: true, Mode: "random"},
		"unknown alldown": {Enabled: true, OnAllDown: "panic"},
	} {
		if FastestPolicyProblem(list(f)) == nil {
			t.Errorf("%s: not refused", name)
		}
	}
	for name, f := range map[string]*FastestPolicy{
		"none":     nil,
		"defaults": {Enabled: true},
		"set":      {Enabled: true, IntervalSec: 60, MinDwellSec: 120, SwitchDeltaMs: 50, SwitchDeltaPct: 20},
	} {
		if err := FastestPolicyProblem(list(f)); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}
