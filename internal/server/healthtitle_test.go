package server

import "testing"

// A check's title must not claim what its result denies ("VPN servers reachable" over "1 of 3
// unreachable"): a pass keeps the claim, warn/fail name the problem, na names the topic.
func TestTitleFromResult(t *testing.T) {
	cases := []struct {
		id, status, label, want string
	}{
		{"endpoint_reach", "pass", "VPN servers reachable", "VPN servers reachable"},
		{"endpoint_reach", "warn", "VPN servers reachable", "Some VPN servers are unreachable"},
		{"endpoint_reach", "fail", "VPN servers reachable", "VPN servers are unreachable"},
		{"endpoint_reach", "na", "VPN servers reachable", "VPN servers"},
		{"disk-space", "fail", "Router storage has room", "Router storage is low"},
		{"conntrack", "na", "Connection-tracking table has room", "Connection-tracking table"},
		// A neutral label has no entry and is left alone whatever the status.
		{"offload", "warn", "Flow offload (fast path)", "Flow offload (fast path)"},
	}
	for _, c := range cases {
		got := titleFromResult(healthRow{ID: c.id, Status: c.status, Label: c.label}).Label
		if got != c.want {
			t.Errorf("%s/%s: label %q, want %q", c.id, c.status, got, c.want)
		}
	}
}

// Each entry needs both titles, and they must differ.
func TestHealthTitlesAreDistinct(t *testing.T) {
	for id, tt := range healthTitles {
		if tt.problem == "" || tt.topic == "" || tt.problem == tt.topic {
			t.Errorf("%s: problem %q / topic %q must be set and differ", id, tt.problem, tt.topic)
		}
	}
}
