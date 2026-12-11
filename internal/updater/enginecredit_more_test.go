package updater

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The current binary is removed first when only its space makes the new one fit. A write that then
// failed left the router with no binary of that engine at all; the one removed is now held in RAM
// until the new one is in place, and goes back when the write fails.
func TestEngineInstall_AFailedWriteAfterTheCreditPutsTheOldBinaryBack(t *testing.T) {
	payload := []byte(strings.Repeat("N", 4096))
	u, binDir, stage := spaceFixture(t, engineMargin, 1<<20, payload, "hysteria-linux-amd64", nil)
	// The write of hysteria.new cannot succeed: a directory has that name.
	if err := os.Mkdir(filepath.Join(binDir, "hysteria.new"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := u.Install(context.Background(), hyst, "v2.6.0")
	if err == nil || !strings.Contains(err.Error(), "was put back") {
		t.Fatalf("want a failed write that put the binary back, got %v", err)
	}
	fileIs(t, filepath.Join(binDir, "hysteria"), "OLD")
	stageEmpty(t, stage)
}

// The plan that removes the current binary is made before the download. What it counted on is
// measured again before the binary goes: a core started meanwhile holds its file, so removing it
// frees nothing and the write that follows runs out of space with the binary already unlinked.
func TestEngineInstall_TheCreditIsCheckedAgainBeforeTheBinaryGoes(t *testing.T) {
	payload := []byte(strings.Repeat("N", 4096))
	u, binDir, stage := spaceFixture(t, engineMargin, 1<<20, payload, "hysteria-linux-amd64", nil)
	asked := 0
	u.swapCredit = func(string) (uint64, string) {
		asked++
		if asked == 1 {
			return 1 << 20, ""
		}
		return 0, "it is running, and a running program keeps its file until it exits — stop it first"
	}
	_, err := u.Install(context.Background(), hyst, "v2.6.0")
	if err == nil || !strings.Contains(err.Error(), "is running") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("want a refusal naming the binary that started running, got %v", err)
	}
	if asked != 2 {
		t.Errorf("the credit was asked for %d times, want once for the plan and once before the removal", asked)
	}
	fileIs(t, filepath.Join(binDir, "hysteria"), "OLD")
	if ents, _ := os.ReadDir(binDir); len(ents) != 1 {
		t.Errorf("the refusal left files in %s: %d entries", binDir, len(ents))
	}
	stageEmpty(t, stage)
}

// Less would be freed than the plan counted (the binary was replaced by a smaller one meanwhile):
// the credit no longer covers the new binary, so nothing is removed.
func TestEngineInstall_ACreditThatShrankMeanwhileRefuses(t *testing.T) {
	payload := []byte(strings.Repeat("N", 4096))
	u, binDir, stage := spaceFixture(t, engineMargin, 1<<20, payload, "hysteria-linux-amd64", nil)
	asked := 0
	u.swapCredit = func(string) (uint64, string) {
		asked++
		if asked == 1 {
			return 1 << 20, ""
		}
		return 1024, ""
	}
	_, err := u.Install(context.Background(), hyst, "v2.6.0")
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), "is needed") {
		t.Fatalf("want a refusal on the numbers, got %v", err)
	}
	fileIs(t, filepath.Join(binDir, "hysteria"), "OLD")
	stageEmpty(t, stage)
}

// Room that appeared during the download: the binary is not removed after all, and is kept for a
// rollback like in any install that fits.
func TestEngineInstall_RoomThatAppearedKeepsTheRollbackCopy(t *testing.T) {
	payload := []byte(strings.Repeat("N", 4096))
	u, binDir, stage := spaceFixture(t, engineMargin, 1<<20, payload, "hysteria-linux-amd64", nil)
	reads := 0
	u.availBytes = func(dir string) (uint64, bool) {
		if dir == stage {
			return 1 << 30, true
		}
		reads++
		if reads == 1 {
			return engineMargin, true
		}
		return 1 << 30, true
	}
	if _, err := u.Install(context.Background(), hyst, "v2.6.0"); err != nil {
		t.Fatal(err)
	}
	fileIs(t, filepath.Join(binDir, "hysteria"), string(payload))
	fileIs(t, enginePrev(binDir, hyst), "OLD")
	stageEmpty(t, stage)
}

// A temp dir on the flash the binary installs to is not RAM: what is staged there takes the room the
// plan counted, so the plan that removes the current binary first is not made at all.
func TestEngineInstall_AStageOnTheTargetFlashIsNotRAM(t *testing.T) {
	payload := []byte(strings.Repeat("N", 4096))
	u, binDir, stage := spaceFixture(t, engineMargin, 1<<20, payload, "hysteria-linux-amd64", nil)
	u.stageSame = func(st, target string) bool { return st == stage && target == binDir }
	sp := planEngineSpace(withBinary(u.spaceInputs(filepath.Join(binDir, "hysteria"), Asset{}), int64(len(payload)), Asset{}))
	if sp.Stage != StageFlash || sp.UseCredit || sp.Fits {
		t.Errorf("plan with the stage on the target flash: %+v; want staged on flash, no credit, refused", sp)
	}
	_, err := u.Install(context.Background(), hyst, "v2.6.0")
	if err == nil || !strings.Contains(err.Error(), "not enough free space") {
		t.Fatalf("want a space refusal, got %v", err)
	}
	fileIs(t, filepath.Join(binDir, "hysteria"), "OLD")
	stageEmpty(t, stage)

	// With room for both it installs, staged beside the target and with the rollback copy.
	u, binDir, stage = spaceFixture(t, 1<<30, 1<<20, payload, "hysteria-linux-amd64", nil)
	u.stageSame = func(string, string) bool { return true }
	if _, err := u.Install(context.Background(), hyst, "v2.6.0"); err != nil {
		t.Fatal(err)
	}
	fileIs(t, filepath.Join(binDir, "hysteria"), string(payload))
	fileIs(t, enginePrev(binDir, hyst), "OLD")
	stageEmpty(t, stage)
}

// Install refuses on memory whatever the flash holds; the plan now says so, so the page that asks
// whether an install fits and the install itself answer from one number.
func TestPlanEngineSpace_MemoryShort(t *testing.T) {
	in := engineSpaceIn{bin: 45 << 20, exact: true, flashFree: 1 << 30, flashKnown: true, ramFree: 1 << 30, ramKnown: true, mem: 50 << 20, memKnown: true}
	sp := planEngineSpace(in)
	if !sp.Fits || !sp.MemShort || sp.MemNeed != 45<<20+memRestartFloor {
		t.Errorf("45 MiB binary with 50 MiB of memory: %+v; want the flash to fit and the memory short", sp)
	}
	in.mem = 45<<20 + memRestartFloor
	if sp := planEngineSpace(in); sp.MemShort {
		t.Errorf("exactly enough memory read as short: %+v", sp)
	}
	in.memKnown = false
	if sp := planEngineSpace(in); sp.MemShort {
		t.Errorf("an unmeasured memory read as short: %+v", sp)
	}
}

func TestVersionLine(t *testing.T) {
	for out, want := range map[string]string{
		"sing-box version 1.14.3-extended-2.7.3\n\nEnvironment: go1.25.3 linux/arm64\n":               "sing-box version 1.14.3-extended-2.7.3",
		"WARN deprecated option 1.2.3\nsing-box version 1.14.3-extended-2.7.3\nEnvironment: go1.25.3": "sing-box version 1.14.3-extended-2.7.3",
		"hysteria 2.6.0\nmore": "hysteria 2.6.0",
		"":                     "",
	} {
		if got := versionLine(out); got != want {
			t.Errorf("versionLine(%q) = %q, want %q", out, got, want)
		}
	}
}

// A fork release is the fork's by the "-extended" after the upstream version, whatever shape its own
// version has. Read as upstream, upstream sing-box replaced it as an ordinary update.
func TestParseVariant_ForkVersionsOfOtherShapes(t *testing.T) {
	for _, c := range []struct{ in, base, fork, raw, label string }{
		{"sing-box version 1.14.3-extended-2.7", "1.14.3", "2.7", "1.14.3-extended-2.7", "sing-box-extended 2.7 (sing-box 1.14.3)"},
		{"v1.14.3-extended-v2.7.3", "1.14.3", "2.7.3", "1.14.3-extended-2.7.3", "sing-box-extended 2.7.3 (sing-box 1.14.3)"},
		{"sing-box version 1.14.3-extended", "1.14.3", "", "1.14.3-extended", "sing-box-extended (sing-box 1.14.3)"},
		{"1.15.0-alpha.16-extended-3.0.0-beta.1", "1.15.0-alpha.16", "3.0.0-beta.1", "1.15.0-alpha.16-extended-3.0.0-beta.1", "sing-box-extended 3.0.0-beta.1 (sing-box 1.15.0-alpha.16)"},
	} {
		v := ParseVariant(c.in)
		if v.Kind != VariantExtended || v.Base != c.base || v.Fork != c.fork || v.Raw() != c.raw || v.Label() != c.label {
			t.Errorf("ParseVariant(%q) = %+v, raw %q, label %q", c.in, v, v.Raw(), v.Label())
		}
	}
	// Such a build is never offered upstream as an update, and its own line decides nothing it cannot read.
	if newer, decided := CompareVariant("1.14.3-extended-2.7", "v1.14.9"); newer || !decided {
		t.Errorf("upstream over a fork of an unusual version: newer=%v decided=%v", newer, decided)
	}
	if newer, _ := CompareVariant("1.14.3-extended-2.7", "v1.14.3-extended-2.8.0"); newer {
		t.Error("a fork version that cannot be compared was read as older")
	}
}
