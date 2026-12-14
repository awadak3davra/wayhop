package server

import (
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// A "From URL" rule-set list whose source failed its last probe is named in the review with what
// happens on Apply (the core fetches it itself at start). Before, Review listed it only as "Added".
func TestSourceFailureFindingsNamesFailingRuleSetSource(t *testing.T) {
	p := &model.Profile{RoutingLists: []model.RoutingList{
		{ID: "dead", Name: "SRS Dead", Enabled: true, Source: "https://192.0.2.2/y.srs"},
		{ID: "fine", Name: "Fine", Enabled: true, Source: "https://198.51.100.7/ok.srs"},
		{ID: "off", Name: "Off", Enabled: false, Source: "https://192.0.2.3/z.srs"},
		{ID: "text", Name: "Text", Enabled: true, Source: "https://192.0.2.4/list.lst"}, // not a rule-set: never sent to the core
	}}
	failing := func(rl *model.RoutingList) (string, bool) {
		if rl.ID == "fine" {
			return "", false
		}
		return "dial tcp 192.0.2.2:443: i/o timeout", true
	}
	got := sourceFailureFindings(p, failing)
	if len(got) != 1 {
		t.Fatalf("findings = %+v, want exactly one for the enabled failing rule-set", got)
	}
	f := got[0]
	if f.ID != "list.source_failing" || f.Item != "SRS Dead" || f.Severity != platform.SeverityDegraded {
		t.Fatalf("finding = %+v", f)
	}
	if !strings.Contains(f.Detail, "core does not start") || f.Remedy == "" || f.Blocks != platform.BlocksFeature {
		t.Fatalf("detail/remedy do not say what Apply does: %q / %q", f.Detail, f.Remedy)
	}
}

// The failure note follows the probe: a later success clears it, and an edited source no longer
// matches the old failure.
func TestSourceFailureForTracksProbeAnswers(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	rl := &model.RoutingList{ID: "l1", Source: "https://192.0.2.2/y.srs"}
	via := s.feedVia(*rl)
	s.noteSourceProbe("l1", rl.Source, via, false, "HTTP 404 Not Found")
	if msg, ok := s.sourceFailureFor(rl); !ok || msg != "HTTP 404 Not Found" {
		t.Fatalf("sourceFailureFor = %q, %v", msg, ok)
	}
	edited := *rl
	edited.Source = "https://203.0.113.9/z.srs"
	if _, ok := s.sourceFailureFor(&edited); ok {
		t.Fatal("an edited source still reads as failing")
	}
	s.noteSourceProbe("l1", rl.Source, via, true, "")
	if _, ok := s.sourceFailureFor(rl); ok {
		t.Fatal("a successful probe did not clear the failure")
	}
}
