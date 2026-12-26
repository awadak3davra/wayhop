package importer

import "testing"

// QA-248: a domain.conf line of names without "/Target" is reported as such, not as an invalid name.
func TestHydraNamesWithoutTargetSayWhy(t *testing.T) {
	got := ParseHydraRoute("youtube.com,googlevideo.com/HydraRoute\n" +
		"example.org, cdn.example.org\n" +
		"garbage text here\n")
	reasons := map[string]string{}
	for _, s := range got.Skipped {
		reasons[s.Entry] = s.Reason
	}
	if r := reasons["example.org, cdn.example.org"]; r != HydraSkipNoTarget {
		t.Errorf("names without a target: %q, want %q (skipped %+v)", r, HydraSkipNoTarget, got.Skipped)
	}
	if r := reasons["garbage text here"]; r != HydraSkipInvalid {
		t.Errorf("a line that is no rule: %q, want %q", r, HydraSkipInvalid)
	}
	if len(got.Targets) != 1 || len(got.Targets[0].Domains) != 2 {
		t.Fatalf("targets: %+v", got.Targets)
	}
}
