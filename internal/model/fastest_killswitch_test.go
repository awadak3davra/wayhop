package model

import "testing"

// A kill switch covers a member of a nested group as it covers a direct member.
func TestEndpointKillSwitchNested(t *testing.T) {
	p := &Profile{Groups: []Group{
		{ID: "outer", KillSwitch: true, Members: []string{"inner", "a"}},
		{ID: "inner", Members: []string{"b", "loop"}},
		{ID: "loop", Members: []string{"inner"}},
		{ID: "plain", Members: []string{"c"}},
	}}
	for id, want := range map[string]bool{"a": true, "b": true, "c": false, "": false, "gone": false} {
		if got := EndpointKillSwitch(p, id); got != want {
			t.Errorf("%q: got %v want %v", id, got, want)
		}
	}
	if EndpointKillSwitch(nil, "a") {
		t.Error("nil profile")
	}
}
