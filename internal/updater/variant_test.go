package updater

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// Public issue #1: "1.14.3-extended-2.7.3" is the sing-box-extended fork, not vanilla 1.14.3.
func TestParseVariant(t *testing.T) {
	cases := []struct {
		in               string
		kind, base, fork string
		label            string
	}{
		{"sing-box version 1.14.3-extended-2.7.3\n\nEnvironment: go1.25.3 linux/arm64\n", VariantExtended, "1.14.3", "2.7.3",
			"sing-box-extended 2.7.3 (sing-box 1.14.3)"},
		{"v1.14.6-extended-2.7.4", VariantExtended, "1.14.6", "2.7.4", "sing-box-extended 2.7.4 (sing-box 1.14.6)"},
		{"sing-box version 1.14.5\n\nEnvironment: go1.25.3 linux/arm64", "", "1.14.5", "", "sing-box 1.14.5"},
		{"v1.14.5", "", "1.14.5", "", "sing-box 1.14.5"},
		{"sing-box version 1.15.0-alpha.16", "", "1.15.0-alpha.16", "", "sing-box 1.15.0-alpha.16"},
		{"v1.13.0-beta.5", "", "1.13.0-beta.5", "", "sing-box 1.13.0-beta.5"},
		{"v1.12.0-rc.1", "", "1.12.0-rc.1", "", "sing-box 1.12.0-rc.1"},
		{"v1.15.0-beta.1-extended-2.8.0-beta.2", VariantExtended, "1.15.0-beta.1", "2.8.0-beta.2",
			"sing-box-extended 2.8.0-beta.2 (sing-box 1.15.0-beta.1)"},
		{"", "", "", "", ""},
		{"nightly", "", "", "", ""},
	}
	for _, c := range cases {
		v := ParseVariant(c.in)
		if v.Kind != c.kind || v.Base != c.base || v.Fork != c.fork {
			t.Errorf("ParseVariant(%q) = %+v, want kind=%q base=%q fork=%q", c.in, v, c.kind, c.base, c.fork)
		}
		if got := v.Label(); got != c.label {
			t.Errorf("Label(%q) = %q, want %q", c.in, got, c.label)
		}
	}
	if got := ParseVariant("sing-box version 1.14.3-extended-2.7.3").Raw(); got != "1.14.3-extended-2.7.3" {
		t.Errorf("Raw = %q", got)
	}
	// The x.y.z every feature gate compares stays the upstream base.
	if got := parseVersion("sing-box version 1.14.3-extended-2.7.3"); got != "1.14.3" {
		t.Errorf("parseVersion = %q, want the upstream base", got)
	}
}

func TestCompareVariant(t *testing.T) {
	cases := []struct {
		cur, latest    string
		newer, decided bool
	}{
		// The report: upstream 1.14.5 is not an update to the fork on 1.14.3.
		{"1.14.3-extended-2.7.3", "v1.14.5", false, true},
		{"1.14.3-extended-2.7.3", "v1.14.6-extended-2.7.4", true, true},
		{"1.14.6-extended-2.7.4", "v1.14.6-extended-2.7.4", false, true},
		{"1.14.6-extended-2.7.4", "v1.14.3-extended-2.7.3", false, true},
		// Nor is the fork an update to upstream.
		{"1.14.3", "v1.14.6-extended-2.7.4", false, true},
		{"1.14.3", "v1.14.5", true, true},
		{"1.14.5", "v1.14.5", false, true},
		{"1.15.0-alpha.16", "v1.15.0", true, true},
		{"1.15.0-alpha.15", "v1.15.0-alpha.16", true, true},
		{"1.13.0-beta.5", "v1.13.0-rc.1", true, true},
		{"1.14.5", "v1.15.0-beta.1", true, true},
		{"", "v1.14.5", true, true},
		{"1.14.5", "nightly", false, false},
	}
	for _, c := range cases {
		n, d := CompareVariant(c.cur, c.latest)
		if n != c.newer || d != c.decided {
			t.Errorf("CompareVariant(%q, %q) = %v,%v want %v,%v", c.cur, c.latest, n, d, c.newer, c.decided)
		}
	}
}

// The fork's releases are fetched from the fork, and its asset list (verified 2026-12-02) yields the
// same build the panel takes upstream: not the -compressed or -purego tarballs, apps or Android.
func TestForkLineAndAsset(t *testing.T) {
	sb := *EngineByID("sing-box")
	if got := EngineForTag(sb, "v1.14.5"); got.Repo != "SagerNet/sing-box" {
		t.Errorf("upstream tag went to %s", got.Repo)
	}
	fork := EngineForTag(sb, "v1.14.6-extended-2.7.4")
	if fork.Repo != ExtendedRepo || fork.BinName != "sing-box" || fork.ID != "sing-box" {
		t.Fatalf("fork tag: %+v", fork)
	}
	if len(sb.Skip) != 0 {
		t.Error("LineEngine must not modify the catalogue entry")
	}
	if other := EngineForTag(*EngineByID("mihomo"), "v1.14.6-extended-2.7.4"); other.Repo != "MetaCubeX/mihomo" {
		t.Error("only sing-box has a fork line")
	}
	p := "sing-box-1.14.6-extended-2.7.4-"
	var assets []Asset
	for _, n := range []string{"linux-arm64-compressed.tar.gz", "linux-arm64-glibc.tar.gz", "linux-arm64-musl.tar.gz",
		"linux-arm64-purego.tar.gz", "linux-arm64.tar.gz", "android-arm64.tar.gz", "android-arm64-compressed.tar.gz"} {
		assets = append(assets, Asset{Name: p + n})
	}
	assets = append(assets, Asset{Name: "SFL-1.14.6-extended-2.7.4-aarch64.pkg.tar.zst"}, Asset{Name: "SFL-1.14.6-extended-2.7.4-arm64.deb"})
	got := pickAssetFor(fork, assets, "arm64")
	if got == nil || got.Name != p+"linux-arm64-musl.tar.gz" {
		t.Errorf("picked %+v, want the musl tarball", got)
	}
}

// installedFork puts a runnable fake sing-box that reports version into dir.
func installedFork(t *testing.T, dir, version string) Engine {
	t.Helper()
	fake, _ := updater_installFakeEngine(t, dir, "sing-box", version)
	t.Setenv(updater_helperEnv, version)
	e := *EngineByID("sing-box")
	e.BinName, e.VersionArgs = fake.BinName, fake.VersionArgs
	return e
}

func TestInstalledReportsFork(t *testing.T) {
	dir := t.TempDir()
	e := installedFork(t, dir, "1.14.3-extended-2.7.3")
	in := New(dir, "arm64", nil).Installed(e)
	if in.Version != "1.14.3" || in.Variant != VariantExtended || in.VariantVersion != "2.7.3" ||
		in.RawVersion != "1.14.3-extended-2.7.3" || in.Label != "sing-box-extended 2.7.3 (sing-box 1.14.3)" {
		t.Errorf("Installed = %+v", in)
	}
	if line := LineEngine(e, in.Variant); line.Repo != ExtendedRepo {
		t.Errorf("the installed fork's line lists %s", line.Repo)
	}
}

// Public issue #1 (14.12): the Components page showed 1.14.9-extended-2.7.5 with no version. The
// string is read like 1.14.3-extended-2.7.3 by the Installed path that page uses.
func TestInstalledReportsBothForkReleases(t *testing.T) {
	for raw, want := range map[string][3]string{
		"1.14.9-extended-2.7.5": {"1.14.9", "2.7.5", "sing-box-extended 2.7.5 (sing-box 1.14.9)"},
		"1.14.3-extended-2.7.3": {"1.14.3", "2.7.3", "sing-box-extended 2.7.3 (sing-box 1.14.3)"},
	} {
		dir := t.TempDir()
		in := New(dir, "arm64", nil).Installed(installedFork(t, dir, raw))
		if !in.Present || in.Version != want[0] || in.Variant != VariantExtended || in.VariantVersion != want[1] ||
			in.RawVersion != raw || in.Label != want[2] {
			t.Errorf("%s: Installed = %+v", raw, in)
		}
	}
}

// Upstream over the fork is refused before anything is fetched, unless the switch was confirmed;
// a fork tag is looked up in the fork's repository.
func TestInstallRefusesUnconfirmedVariantSwitch(t *testing.T) {
	dir := t.TempDir()
	e := installedFork(t, dir, "1.14.3-extended-2.7.3")
	rt := &updater_jsonRT{}
	u := New(dir, "arm64", nil)
	u.hc = &http.Client{Transport: rt}

	_, err := u.Install(context.Background(), e, "v1.14.5")
	var vs *VariantSwitchError
	if !errors.As(err, &vs) {
		t.Fatalf("upstream over the fork: %v, want a VariantSwitchError", err)
	}
	if !strings.Contains(err.Error(), "sing-box-extended 2.7.3 (sing-box 1.14.3)") || !strings.Contains(err.Error(), "upstream sing-box") {
		t.Errorf("message does not name both lines: %v", err)
	}
	if len(rt.fetched) != 0 {
		t.Errorf("a refused switch fetched %v", rt.fetched)
	}

	_, err = u.InstallWith(context.Background(), e, "v1.14.5", InstallOptions{ReplaceVariant: true})
	if errors.As(err, &vs) {
		t.Fatal("a confirmed switch was refused again")
	}
	if len(rt.fetched) == 0 || !strings.Contains(rt.fetched[0], "SagerNet/sing-box") {
		t.Errorf("confirmed upstream install looked up %v", rt.fetched)
	}

	rt.fetched = nil
	_, err = u.Install(context.Background(), e, "v1.14.6-extended-2.7.4")
	if errors.As(err, &vs) {
		t.Fatalf("a fork update was treated as a switch: %v", err)
	}
	if len(rt.fetched) == 0 || !strings.Contains(rt.fetched[0], ExtendedRepo) {
		t.Errorf("the fork's update looked up %v, want %s", rt.fetched, ExtendedRepo)
	}
}

func TestInstallUpstreamOverUpstreamIsNotASwitch(t *testing.T) {
	dir := t.TempDir()
	e := installedFork(t, dir, "1.14.3")
	u := New(dir, "arm64", nil)
	u.hc = &http.Client{Transport: &updater_jsonRT{}}
	var vs *VariantSwitchError
	if _, err := u.Install(context.Background(), e, "v1.14.5"); errors.As(err, &vs) {
		t.Fatalf("upstream update refused as a switch: %v", err)
	}
	if _, err := u.Install(context.Background(), e, "v1.14.6-extended-2.7.4"); !errors.As(err, &vs) {
		t.Fatalf("the fork over upstream must be confirmed too: %v", err)
	}
}
