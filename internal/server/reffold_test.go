package server

import (
	"slices"
	"testing"

	"wayhop/internal/model"
)

// A review entry gives one reason for all its items, so broken references with different causes are
// different entries, and those with the same one stay together.
func TestBrokenReferencesFoldByCause(t *testing.T) {
	var raw []PlanFinding
	for _, rp := range []model.RefProblem{
		{Kind: "group", ID: "g", Target: "gone", Message: `group "g": member "gone" does not resolve`, Missing: true},
		{Kind: "routing list", ID: "a", Target: "gone", Message: `routing list "a": outbound "gone" does not resolve`, Missing: true},
		{Kind: "routing list", ID: "b", Target: "off", Message: `routing list "b": outbound "off" targets a disabled endpoint`},
		{Kind: "rule", ID: "r", Target: "gone", Message: `rule "r": outbound "gone" does not resolve`, Missing: true},
	} {
		raw = append(raw, refProblemFinding(rp))
	}
	got := foldFindings(raw, nil)
	if len(got) != 3 {
		t.Fatalf("%d entries, want one per cause: %+v", len(got), got)
	}
	if !slices.Equal(got[0].Items, []string{`group "g"`, `routing list "a"`}) || got[0].Fix != nil {
		t.Errorf("the missing exit's entry = %+v", got[0])
	}
	if !slices.Equal(got[1].Items, []string{`routing list "b"`}) || got[1].Detail != raw[2].Detail || got[1].Remedy == got[0].Remedy {
		t.Errorf("the switched-off exit's entry = %+v", got[1])
	}
	if got[2].Fix == nil || got[2].Fix.ID != "r" {
		t.Errorf("the rule lost its button: %+v", got[2])
	}
}
