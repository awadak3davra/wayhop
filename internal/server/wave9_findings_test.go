package server

import (
	"strings"
	"testing"

	"wayhop/internal/platform"
)

// H3-01: one credential finding for two connections missing different values names each value with
// its own connection, not the first connection's value for both.
func TestFoldFindingsPerItemArgs(t *testing.T) {
	mk := func(item, field string) PlanFinding {
		return PlanFinding{ID: "endpoint.credential", Setting: "credential", Item: item,
			Severity: platform.SeverityDegraded, Reason: platform.ReasonSavedValueIncompat, Blocks: platform.BlocksFeature,
			Detail: "This connection has no {0}, so the server will refuse it. Everything else keeps working; this exit will not come up.",
			Remedy: "Open the connection and fill in the {0}, or switch it off until you have one.", Args: []string{field}}
	}
	out := foldFindings([]PlanFinding{mk("Reality DE", "uuid"), mk("Hysteria2 JP", "password")}, nil)
	if len(out) != 1 {
		t.Fatalf("want one folded finding, got %d", len(out))
	}
	f := out[0]
	if !strings.Contains(f.Detail, "Reality DE: uuid; Hysteria2 JP: password") || strings.Contains(f.Detail, "This connection has no uuid") {
		t.Fatalf("detail must name each value with its connection: %q", f.Detail)
	}
	if len(f.Args) != 1 || f.DetailTpl == "" || f.Count != 2 {
		t.Fatalf("finding %+v", f)
	}
	// The same value for all keeps the one-value sentence.
	same := foldFindings([]PlanFinding{mk("A", "uuid"), mk("B", "uuid")}, nil)
	if !strings.Contains(same[0].Detail, "This connection has no uuid") {
		t.Fatalf("same value: %q", same[0].Detail)
	}
}
