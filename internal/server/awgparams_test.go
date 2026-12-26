package server

import (
	"strings"
	"testing"

	"wayhop/internal/model"
)

// AmneziaWG values bring-up refuses are refused at save; a stored config keeps saving.
func TestAWGParamsCheckedAtSave(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	ep := func(extra map[string]any) model.Endpoint {
		p := map[string]any{"private_key": key, "peer_public_key": key}
		for k, v := range extra {
			p[k] = v
		}
		return model.Endpoint{ID: "a", Protocol: model.ProtoAmneziaWG, Params: p}
	}
	for _, c := range []struct {
		params map[string]any
		want   string
	}{
		{map[string]any{"jc": float64(4), "jmin": float64(40), "jmax": float64(70), "s1": float64(15), "h1": "123456", "h2": "1000-2000"}, ""},
		{map[string]any{"jc": float64(200)}, "Jc is \"200\""},
		{map[string]any{"jc": float64(5), "jmin": float64(900), "jmax": float64(100)}, "Jmin 900 is above Jmax 100"},
		{map[string]any{"jc": float64(0), "jmin": float64(900), "jmax": float64(100)}, ""}, // junk off
		{map[string]any{"s1": float64(70000)}, "S1 is \"70000\""},
		{map[string]any{"h1": "abc"}, "H1: "},
		{map[string]any{"h3": "20-10"}, "runs backwards"},
	} {
		got := wgFieldProblem(nil, ep(c.params))
		if (c.want == "") != (got == "") || (c.want != "" && !strings.Contains(got, c.want)) {
			t.Errorf("%v: got %q, want %q", c.params, got, c.want)
		}
	}
	// Stored as it is: an unchanged bad value does not block an edit of something else.
	stored := ep(map[string]any{"jc": float64(5), "jmin": float64(900), "jmax": float64(100), "h1": "abc"})
	edit := ep(map[string]any{"jc": float64(5), "jmin": float64(900), "jmax": float64(100), "h1": "abc"})
	edit.Name = "renamed"
	if got := wgFieldProblem(&stored, edit); got != "" {
		t.Errorf("an unchanged stored config was refused: %q", got)
	}
}
