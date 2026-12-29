package server

import (
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/store"
	"wayhop/internal/updater"
)

func TestDirectRefusedAtOnce(t *testing.T) {
	refused := updater.Attempt{Source: "direct", Category: updater.CatConnect, MS: 2,
		Detail: "dial tcp 192.0.2.1:443: connect: connection refused"}
	cases := []struct {
		name string
		at   []updater.Attempt
		want bool
	}{
		{"refused in 2 ms", []updater.Attempt{refused}, true},
		{"refused, but slowly", []updater.Attempt{{Source: "direct", Category: updater.CatConnect, MS: 3000, Detail: refused.Detail}}, false},
		{"a timeout is a slow or blocked internet", []updater.Attempt{{Source: "direct", Category: updater.CatTimeout, MS: 10000}}, false},
		{"only a mirror refused", []updater.Attempt{{Source: "mirror", Category: updater.CatConnect, MS: 2, Detail: refused.Detail}}, false},
		{"no route is not a refusal", []updater.Attempt{{Source: "direct", Category: updater.CatConnect, MS: 2, Detail: "connect: no route to host"}}, false},
	}
	for _, c := range cases {
		if got := directRefusedAtOnce(c.at); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// After sing-box was removed on OpenWrt, the lists it carried kept being handed to it and the update
// check was refused at once; the hint names what still needs the core instead of "cannot connect".
func TestRefusedHint_NamesWhatStillNeedsTheMissingCore(t *testing.T) {
	refused := []updater.Attempt{{Source: "direct", Category: updater.CatConnect, MS: 2,
		Detail: "dial tcp 192.0.2.1:443: connect: connection refused"}}
	st, err := store.Open(filepath.Join(t.TempDir(), "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	s := &Server{cfg: cfg, store: st, platformOf: func() platform.Platform { return platform.OpenWrt }}

	hint := func(a []updater.Attempt) string {
		return s.refusedHint(a).In(func(sentence string) string { return sentence })
	}
	if got := hint(nil); got != "" {
		t.Fatalf("no attempts: hint %q, want none", got)
	}
	generic := hint(refused)
	if !strings.Contains(generic, "refused the connection at once") || strings.Contains(generic, "still needs sing-box") || strings.Contains(generic, "Still needs sing-box") {
		t.Fatalf("empty profile: hint %q, want the generic refusal", generic)
	}

	need := platform.DetectCapabilities().SingboxRequired
	if len(need) == 0 {
		t.Skip("this host's capability probe lists no core-only protocol")
	}
	if err := st.Replace(model.Profile{Endpoints: []model.Endpoint{{ID: "pp", Name: "Pretzel Pipeline",
		Engine: model.EngineSingBox, Protocol: model.Protocol(need[0]), Server: "203.0.113.10", Port: 443, Enabled: true}}}); err != nil {
		t.Fatal(err)
	}
	got := hint(refused)
	if !strings.Contains(got, "Still needs sing-box: Pretzel Pipeline.") || !strings.Contains(got, "Pretzel Pipeline") {
		t.Fatalf("core-only exit, no core: hint %q, want it to name the exit", got)
	}

	// One that is switched off carries nothing, so it is no reason for a refusal.
	off := st.Profile()
	off.Endpoints[0].Enabled = false
	if err := st.Replace(off); err != nil {
		t.Fatal(err)
	}
	if got := hint(refused); strings.Contains(got, "Pretzel Pipeline") {
		t.Fatalf("the exit is off: hint %q names it", got)
	}
}
