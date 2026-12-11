package updater

import "testing"

func TestSelfAsset(t *testing.T) {
	assets := []Asset{
		{Name: "wayhop-0.1.0-arm64.tar.gz"},
		{Name: "wayhop-0.1.0-arm64-openwrt.tar.gz"},
		{Name: "wayhop-0.1.0-amd64.tar.gz"},
		{Name: "wayhop-0.1.0-arm.tar.gz"},
		{Name: "wayhop-0.1.0-mipsle-openwrt.tar.gz"},
		{Name: "SHA256SUMS"},
	}
	cases := map[string]string{
		"arm64":  "wayhop-0.1.0-arm64-openwrt.tar.gz", // openwrt package preferred
		"amd64":  "wayhop-0.1.0-amd64.tar.gz",
		"arm":    "wayhop-0.1.0-arm.tar.gz", // must NOT match arm64
		"mipsle": "wayhop-0.1.0-mipsle-openwrt.tar.gz",
		"mips":   "", // none present (must NOT grab mipsle)
	}
	for arch, want := range cases {
		got := ""
		if a := selfAsset(assets, arch); a != nil {
			got = a.Name
		}
		if got != want {
			t.Errorf("selfAsset(%q) = %q, want %q", arch, got, want)
		}
	}
}

func TestNewer(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        bool
	}{
		{"0.1.0-ef26078", "v0.1.1", true},
		{"0.1.0-ef26078", "v0.1.0", false},
		{"0.1.0", "v0.2.0", true},
		{"0.2.0", "v0.1.9", false},
		{"0.1.0-dev", "nightly-9822def", false}, // unparseable latest -> don't auto-update
		{"", "v0.1.0", true},                    // unknown current -> treat as older
		{"0.1.0", "v0.1.0", false},
		{"0.9.0", "v0.10.0", true}, // numeric per-component, not lexical
		{"0.5.5", "v0.5.5-r2", true},
		{"0.5.5-r2", "v0.5.5-r2", false},
		{"0.5.5-r2", "v0.5.5", false},
		{"0.5.5-r2", "v0.5.5-r3", true},
		// A pre-release is older than its release and newer than the release before it.
		{"0.6.0-rc1", "v0.6.0", true},
		{"0.6.0", "v0.6.0-rc1", false},
		{"0.6.0-rc1", "v0.6.0-rc2", true},
		{"0.6.0-rc2", "v0.6.0-rc1", false},
		{"0.6.0-rc1", "v0.6.0-rc1", false},
		{"0.6.0-rc1", "v0.5.12", false},
		{"0.5.12", "v0.6.0-rc1", true},
		{"1.13.0-beta.5", "v1.13.0-rc.1", true},
		{"1.13.0-alpha.9", "v1.13.0-beta.1", true},
		{"0.6.0-rc", "v0.6.0", true},
		{"0.6.0-rc1", "v0.6.0-r2", true},
		// A suffix that is not a pre-release keeps reading as the plain version.
		{"0.6.0-rcfoo", "v0.6.0", false},
	}
	for _, c := range cases {
		if got := Newer(c.cur, c.latest); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.cur, c.latest, got, c.want)
		}
	}
}
