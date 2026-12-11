package updater

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The router in public issue #1: OpenWrt arm64, 48.1 MB free on /overlay, a 45.1 MB sing-box in
// /usr/bin, a 28.4 MB tarball.
const (
	issueFree    = 48_100_000
	issueArchive = 28_400_000
	issueOld     = 45_100_000
)

func TestEngineSpaceIssueNumbers(t *testing.T) {
	// What was refused: 3x the tarball + margin, ~89 MB, for a binary that is nowhere near that.
	if old := peakInstallDisk(issueArchive, "sing-box-1.14.5-linux-arm64.tar.gz", false); old < 89_000_000 || old > 89_500_000 {
		t.Fatalf("the old estimate moved: %d", old)
	}
	ram := engineSpaceIn{ramFree: 120_000_000, ramKnown: true, mem: 180_000_000, memKnown: true,
		flashFree: issueFree, flashKnown: true}

	t.Run("upstream binary fits in the free space alone", func(t *testing.T) {
		in := ram
		in.bin, in.exact, in.creditWhy = 40_000_000, true, "it is running"
		sp := planEngineSpace(in)
		if !sp.Fits || sp.UseCredit || sp.Stage != StageRAM || sp.Need != 40_000_000+engineMargin {
			t.Errorf("%+v", sp)
		}
	})
	t.Run("as big as the old one: fits only by counting it, staged in RAM", func(t *testing.T) {
		in := ram
		in.bin, in.exact, in.credit = issueOld, true, issueOld
		sp := planEngineSpace(in)
		if !sp.Fits || !sp.UseCredit || sp.Stage != StageRAM || sp.Room != issueFree+issueOld {
			t.Errorf("%+v", sp)
		}
	})
	t.Run("the old one is running: no credit, the refusal states the numbers", func(t *testing.T) {
		in := ram
		in.bin, in.exact, in.creditWhy = issueOld, true, "it is running, and a running program keeps its file until it exits — stop it first"
		sp := planEngineSpace(in)
		if sp.Fits {
			t.Fatalf("%+v", sp)
		}
		if got := sp.Shortfall(); got != 2 { // 45.1 + 4.19 - 48.1 = 1.19 MB -> 2 MiB rounded up
			t.Errorf("shortfall %d MiB", got)
		}
		msg := engineSpaceRefusal("sing-box", "/usr/bin", sp).Error()
		for _, want := range []string{"45.1 MB", "49.3 MB", "48.1 MB", "is running", "free at least 2 MiB more"} {
			if !strings.Contains(msg, want) {
				t.Errorf("refusal lacks %q: %s", want, msg)
			}
		}
	})
	t.Run("RAM too small: staged on flash, where the old binary cannot be counted", func(t *testing.T) {
		in := ram
		in.ramFree = 30_000_000
		in.bin, in.exact, in.credit = issueOld, true, issueOld
		sp := planEngineSpace(in)
		if sp.Fits || sp.Stage != StageFlash || sp.Room != issueFree {
			t.Errorf("%+v", sp)
		}
		if msg := engineSpaceRefusal("sing-box", "/usr/bin", sp).Error(); !strings.Contains(msg, "RAM") {
			t.Errorf("refusal does not say why the old binary does not count: %s", msg)
		}
	})
	t.Run("256 MB router with little MemAvailable stages on flash", func(t *testing.T) {
		in := ram
		in.mem = 50_000_000
		in.bin, in.exact = 40_000_000, true
		sp := planEngineSpace(in)
		if sp.Stage != StageFlash || !sp.Fits {
			t.Errorf("%+v", sp)
		}
	})
	t.Run("pre-download lower bound only refuses the impossible", func(t *testing.T) {
		in := withBinary(ram, issueArchive, Asset{Name: "x.tar.gz", Size: issueArchive})
		if sp := planEngineSpace(in); !sp.Fits {
			t.Errorf("the archive's own size fits 48.1 MB: %+v", sp)
		}
	})
	t.Run("unmeasured flash never refuses", func(t *testing.T) {
		sp := planEngineSpace(engineSpaceIn{bin: 1 << 30})
		if !sp.Fits || sp.Shortfall() != 0 {
			t.Errorf("%+v", sp)
		}
	})
	t.Run("a zip staged on flash sits beside the binary", func(t *testing.T) {
		sp := planEngineSpace(engineSpaceIn{bin: 30_000_000, archive: 18_800_000, flashFree: 100_000_000, flashKnown: true})
		if sp.Need != 30_000_000+18_800_000+engineMargin || sp.Stage != StageFlash {
			t.Errorf("%+v", sp)
		}
	})
}

// spaceFixture: binDir holds OLD; flash and RAM report fixed free space through the seams.
func spaceFixture(t *testing.T, flashFree uint64, credit uint64, payload []byte, assetName string, body []byte) (*Updater, string, string) {
	t.Helper()
	binDir, stage := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "hysteria"), []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if body == nil {
		body = payload
	}
	tag := "v2.6.0"
	rel := updaterinstall_releaseJSON(t, tag, []Asset{{Name: assetName,
		URL:    "https://github.com/apernet/hysteria/releases/download/" + tag + "/" + assetName,
		Digest: updaterinstall_sha256(body), Size: int64(len(body))}})
	u := New(binDir, "amd64", nil)
	u.hc = &http.Client{Transport: &updater_jsonRT{routes: []updater_route{
		{suffix: "/releases/tags/" + tag, status: http.StatusOK, body: rel},
		{suffix: "/" + assetName, status: http.StatusOK, body: body},
	}}}
	u.selfStageDir = stage
	u.availBytes = func(dir string) (uint64, bool) {
		if dir == stage {
			return 1 << 30, true
		}
		return flashFree, true
	}
	u.swapCredit = func(string) (uint64, string) {
		if credit == 0 {
			return 0, "it is running, and a running program keeps its file until it exits — stop it first"
		}
		return credit, ""
	}
	return u, binDir, stage
}

var hyst = Engine{ID: "hysteria", Repo: "apernet/hysteria", BinName: "hysteria"}

func stageEmpty(t *testing.T, stage string) {
	t.Helper()
	if ents, _ := os.ReadDir(stage); len(ents) != 0 {
		t.Errorf("RAM staging left %d entries behind", len(ents))
	}
}

// Room for the new binary: staged in RAM, then swapped with the old one kept for a rollback.
func TestEngineInstallStagesInRAMAndKeepsRollback(t *testing.T) {
	payload := []byte(strings.Repeat("N", 4096))
	u, binDir, stage := spaceFixture(t, 1<<30, 0, payload, "hysteria-linux-amd64", nil)
	if _, err := u.Install(context.Background(), hyst, "v2.6.0"); err != nil {
		t.Fatal(err)
	}
	fileIs(t, filepath.Join(binDir, "hysteria"), string(payload))
	fileIs(t, enginePrev(binDir, hyst), "OLD")
	stageEmpty(t, stage)
}

// Room only by counting the old binary (not running, one name): it goes first, no rollback copy.
func TestEngineInstallCountsTheReplacedBinary(t *testing.T) {
	payload := []byte(strings.Repeat("N", 4096))
	u, binDir, stage := spaceFixture(t, engineMargin, 1<<20, payload, "hysteria-linux-amd64", nil)
	if _, err := u.Install(context.Background(), hyst, "v2.6.0"); err != nil {
		t.Fatal(err)
	}
	fileIs(t, filepath.Join(binDir, "hysteria"), string(payload))
	if _, err := os.Stat(enginePrev(binDir, hyst)); !os.IsNotExist(err) {
		t.Errorf("a rollback copy was kept although its space was counted: %v", err)
	}
	stageEmpty(t, stage)
}

// The same router with the old binary held (running): refused, nothing on flash changes.
func TestEngineInstallRefusesWhenTheOldBinaryIsHeld(t *testing.T) {
	payload := []byte(strings.Repeat("N", 4096))
	u, binDir, stage := spaceFixture(t, engineMargin, 0, payload, "hysteria-linux-amd64", nil)
	_, err := u.Install(context.Background(), hyst, "v2.6.0")
	if err == nil || !strings.Contains(err.Error(), "is running") {
		t.Fatalf("want a refusal naming the running binary, got %v", err)
	}
	fileIs(t, filepath.Join(binDir, "hysteria"), "OLD")
	if ents, _ := os.ReadDir(binDir); len(ents) != 1 {
		t.Errorf("the refusal left files in %s: %d entries", binDir, len(ents))
	}
	stageEmpty(t, stage)
}

// A tarball is sized by its header, not by a multiple of the download: 1 MiB of binary in a ~1 KB
// tarball (which the 3x estimate would size at ~3 KB) installs with exactly 1 MiB + margin free and is
// refused, on the exact number and before it is written, with one byte less.
func TestEngineInstallUsesTheExactSizeFromTheTarHeader(t *testing.T) {
	payload := []byte(strings.Repeat("Z", 1<<20))
	tgz := updaterinstall_tarGz(t, "hysteria-2.6.0", "hysteria", payload)
	name := "hysteria-linux-amd64.tar.gz"

	u, binDir, _ := spaceFixture(t, (1<<20)+engineMargin, 0, payload, name, tgz)
	if _, err := u.Install(context.Background(), hyst, "v2.6.0"); err != nil {
		t.Fatalf("exact size fits: %v", err)
	}
	fileIs(t, filepath.Join(binDir, "hysteria"), string(payload))

	u, binDir, _ = spaceFixture(t, (1<<20)+engineMargin-1, 0, payload, name, tgz)
	_, err := u.Install(context.Background(), hyst, "v2.6.0")
	if err == nil || !strings.Contains(err.Error(), "the binary is 1.0 MB") {
		t.Fatalf("want a refusal on the exact size, got %v", err)
	}
	fileIs(t, filepath.Join(binDir, "hysteria"), "OLD")

	// Fit reads the same number from the header without downloading the rest.
	u, _, _ = spaceFixture(t, 1<<30, 0, payload, name, tgz)
	f, err := u.Fit(context.Background(), hyst, "v2.6.0")
	if err != nil || f.Space == nil || !f.Space.Exact || f.Space.Binary != 1<<20 || !f.Fits {
		t.Fatalf("Fit = %+v, %v (space %+v)", f, err, f.Space)
	}
}
