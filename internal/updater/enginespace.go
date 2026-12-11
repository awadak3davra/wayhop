package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// enginespace.go is what an engine install costs on the router's flash, measured instead of guessed.
//
// The pre-flight used to size every archive at 3x its download and stream the binary straight into
// the install directory. On the router in public issue #1 (OpenWrt arm64, 48.1 MB free on /overlay,
// a 45.1 MB sing-box in /usr/bin) a 28.4 MB sing-box tarball was refused for "~89 MB" it never
// needed: sing-box tarballs unpack ~1.2-1.6x, not 3x.
//
// Now:
//   - the exact size of the binary is read from the tar header before a byte of it is written (Fit
//     reads it the same way, stopping the download there);
//   - the binary is staged in RAM (the temp dir, tmpfs on a router) when RAM can hold it beside what
//     the restart needs, so it is verified before the flash is written once - no partial or
//     mismatched download ever wears the flash; else it is staged beside the target, as before;
//   - the binary being replaced counts as room only when replacing it really frees it: a running core
//     holds its inode until it exits, a second name (the rollback copy) holds it too, and a file of
//     the firmware's read-only layer frees nothing at all. When that credit is what makes it fit, the
//     old binary goes before the new one is written and no rollback copy is kept.

const (
	// engineMargin is the head-room left free on the flash after the install.
	engineMargin = 4 << 20
	// ramStageSlack is what a RAM staging directory keeps free beyond the binary.
	ramStageSlack = 1 << 20
	// memRestartFloor is the MemAvailable the daemon + core + routing keep across a swap.
	memRestartFloor = 16 << 20
	// Where staging goes.
	StageRAM   = "ram"
	StageFlash = "flash"
)

// EngineSpace is the flash/RAM plan of one engine install.
type EngineSpace struct {
	Binary     uint64 `json:"binary_bytes"`            // the unpacked binary (exact when Exact)
	Exact      bool   `json:"exact"`                   // Binary was read from the archive, not estimated
	AtLeast    bool   `json:"at_least,omitempty"`      // Binary is a lower bound (the pre-download check)
	Archive    uint64 `json:"archive_bytes,omitempty"` // a zip staged beside it (random access)
	FlashFree  uint64 `json:"flash_free_bytes"`
	FlashKnown bool   `json:"flash_known"`
	Credit     uint64 `json:"credit_bytes,omitempty"` // what replacing the current binary frees at the swap
	CreditWhy  string `json:"credit_why,omitempty"`   // why the current binary frees nothing
	RAMFree    uint64 `json:"ram_free_bytes,omitempty"`
	RAMKnown   bool   `json:"ram_known"`
	MemAvail   uint64 `json:"mem_avail_bytes,omitempty"`
	MemKnown   bool   `json:"mem_known"`

	// MemShort says the router has less free memory than the install keeps across the swap (MemNeed):
	// Install refuses on it whatever the flash holds, so a plan that fits the flash is still refused.
	MemNeed  uint64 `json:"mem_need_bytes,omitempty"`
	MemShort bool   `json:"mem_short,omitempty"`

	Stage     string `json:"stage"`                // StageRAM or StageFlash
	UseCredit bool   `json:"use_credit,omitempty"` // the old binary is removed before the new one is written
	Need      uint64 `json:"need_bytes"`           // bytes that must be free on the flash
	Room      uint64 `json:"room_bytes"`           // FlashFree, plus Credit where the plan may use it
	Fits      bool   `json:"fits"`
}

type engineSpaceIn struct {
	bin        uint64
	exact      bool
	archive    uint64
	flashFree  uint64
	flashKnown bool
	credit     uint64
	creditWhy  string
	ramFree    uint64
	ramKnown   bool
	mem        uint64
	memKnown   bool
}

// planEngineSpace decides where an install stages and whether it fits. Pure: every input is a number.
func planEngineSpace(in engineSpaceIn) EngineSpace {
	sp := EngineSpace{Binary: in.bin, Exact: in.exact, Archive: in.archive, FlashFree: in.flashFree, FlashKnown: in.flashKnown,
		Credit: in.credit, CreditWhy: in.creditWhy, RAMFree: in.ramFree, RAMKnown: in.ramKnown, MemAvail: in.mem, MemKnown: in.memKnown}
	ramOK := in.ramKnown && in.ramFree >= in.bin+in.archive+ramStageSlack &&
		(!in.memKnown || in.mem >= in.bin+in.archive+memRestartFloor)
	sp.Stage = StageFlash
	if ramOK {
		sp.Stage = StageRAM
	}
	// The restart faults the new binary in while the daemon and the routing stay up.
	sp.MemNeed = in.bin + memRestartFloor
	sp.MemShort = in.memKnown && in.mem < sp.MemNeed
	sp.Need = in.bin + engineMargin
	if !ramOK {
		sp.Need += in.archive // a zip staged beside the target sits there with the binary at the peak
	}
	sp.Room = in.flashFree
	if ramOK {
		sp.Room += in.credit // removed before the copy from RAM; staging on flash needs both at once
	}
	switch {
	case !in.flashKnown:
		sp.Fits = true // never refuse on a stat that could not be taken
	case in.flashFree >= sp.Need:
		sp.Fits = true
	case ramOK && sp.Room >= sp.Need:
		sp.Fits, sp.UseCredit = true, true
	}
	return sp
}

// Shortfall is how many MiB must be freed before the plan fits; 0 when it fits or is unmeasured.
func (sp EngineSpace) Shortfall() uint64 {
	if !sp.FlashKnown || sp.Fits {
		return 0
	}
	return shortfallMiB(sp.Room, sp.Need)
}

func mb(b uint64) string { return fmt.Sprintf("%.1f MB", float64(b)/1e6) }

// engineSpaceRefusal states the numbers the decision was made on.
func engineSpaceRefusal(id, dir string, sp EngineSpace) error {
	size := "~" + mb(sp.Binary) + " (estimated)"
	switch {
	case sp.Exact:
		size = mb(sp.Binary)
	case sp.AtLeast:
		size = "at least " + mb(sp.Binary)
	}
	msg := fmt.Sprintf("not enough free space to install %s in %s: the binary is %s, so %s must be free there (with a %s margin); %s is free",
		id, dir, size, mb(sp.Need), mb(engineMargin), mb(sp.FlashFree))
	switch {
	case sp.Credit > 0 && sp.Stage == StageRAM:
		msg += fmt.Sprintf(", %s counting the %s the current binary frees", mb(sp.Room), mb(sp.Credit))
	case sp.Credit > 0:
		msg += fmt.Sprintf("; the current binary (%s) cannot be counted because RAM (%s free in the temp dir) cannot hold the new one while the old one is removed", mb(sp.Credit), mb(sp.RAMFree))
	case sp.CreditWhy != "":
		msg += "; the current binary cannot be counted: " + sp.CreditWhy
	}
	return fmt.Errorf("%s — free at least %d MiB more there, point the “sing-box binary” setting at a directory with room (the panel installs engines beside it), or install over SSH",
		msg, sp.Shortfall())
}

// stageBase is the directory RAM staging happens under: the temp dir, tmpfs on a router.
func (u *Updater) stageBase() string {
	if u.selfStageDir != "" {
		return u.selfStageDir
	}
	return os.TempDir()
}

// stageOnTarget reports whether the staging directory is on the file system the binary installs to.
// The temp dir is RAM on a router, but it is whatever TMPDIR says: with it on the target's own flash
// the staged copy takes the room the plan counted as free, and the plan that removes the current
// binary first then runs out of space with that binary already gone. Such a stage is not RAM: the
// install stages beside the target, as it does when RAM is short, and counts no credit.
func (u *Updater) stageOnTarget(target string) bool {
	if u.stageSame != nil {
		return u.stageSame(u.stageBase(), target)
	}
	if u.selfStageDir != "" {
		return false // a test's stage: what it and the target hold comes from the seams
	}
	same, known := sameFileSystem(u.stageBase(), target)
	return same && known
}

// replaceCredit is what writing a new binary over path frees, and why it is nothing when it is.
func (u *Updater) replaceCredit(path string) (uint64, string) {
	if u.swapCredit != nil {
		return u.swapCredit(path)
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return 0, ""
	}
	used, links := fileUsage(fi)
	if links > 1 {
		return 0, "another name (a rollback copy) still holds it"
	}
	if held, known := exeInUse(path); held || !known {
		if held {
			return 0, "it is running, and a running program keeps its file until it exits — stop it first"
		}
		return 0, "it could not be established that nothing runs it"
	}
	if lower, known := onOverlayLower(path); lower || !known {
		if lower {
			return 0, "it is part of the read-only firmware image, so replacing it frees nothing"
		}
		return 0, "it could not be established which file-system layer holds it"
	}
	return used, ""
}

// spaceInputs measures everything planEngineSpace needs except the binary's size.
func (u *Updater) spaceInputs(dst string, asset Asset) engineSpaceIn {
	in := engineSpaceIn{}
	in.flashFree, in.flashKnown = u.availAt(filepath.Dir(dst))
	in.credit, in.creditWhy = u.replaceCredit(dst)
	in.ramFree, in.ramKnown = u.availAt(u.stageBase())
	if u.stageOnTarget(filepath.Dir(dst)) {
		in.ramKnown = false
	}
	in.mem, in.memKnown = availMemBytes()
	if strings.HasSuffix(strings.ToLower(asset.Name), ".zip") && asset.Size > 0 {
		in.archive = uint64(asset.Size)
	}
	return in
}

// withBinary completes the inputs with a binary size: exact when size >= 0, else the asset estimate.
func withBinary(in engineSpaceIn, size int64, asset Asset) engineSpaceIn {
	if size >= 0 {
		in.bin, in.exact = uint64(size), true
	} else {
		in.bin = unpackedBytes(asset.Size, asset.Name)
		in.exact = isBareBinaryAsset(asset.Name) && asset.Size > 0
	}
	return in
}

// lowerBoundSize is the least an asset can unpack to: gzip does not make a real binary larger.
func lowerBoundSize(asset Asset) int64 {
	if asset.Size <= 0 {
		return 0
	}
	return asset.Size
}

// stageDirPrefix names RAM staging directories, so a daemon that died mid-install leaves one that the
// next install recognises and removes.
const stageDirPrefix = "wayhop-engine."

func (u *Updater) newRAMStage() (string, error) {
	base := u.stageBase()
	if old, _ := filepath.Glob(filepath.Join(base, stageDirPrefix+"*")); len(old) > 0 {
		// Only stale ones: u.mu serializes this updater's installs, not another process's (or, in tests,
		// another Updater's) staging under the same temp dir.
		for _, d := range old {
			if fi, err := os.Lstat(d); err == nil && fi.IsDir() && time.Since(fi.ModTime()) > selfStageAge {
				_ = os.RemoveAll(d)
			}
		}
	}
	return os.MkdirTemp(base, stageDirPrefix)
}

// --- exact size, read from the archive ------------------------------------

// placeFunc is told the unpacked size of the wanted member before a byte of it is written (-1 when the
// format does not say up front) and answers where to write it, or refuses.
type placeFunc func(size int64) (string, error)

// placeRefusal is a refusal from a placeFunc: it is about this router, so another mirror cannot help.
type placeRefusal struct{ err error }

func (p *placeRefusal) Error() string { return p.err.Error() }
func (p *placeRefusal) Unwrap() error { return p.err }

// errSizeRead stops a download once the member's size is known (the probe's purpose is served).
var errSizeRead = errors.New("size read")

// sizeAnnouncer is implemented by a writer that wants the member size before its first byte.
type sizeAnnouncer interface{ announce(size int64) error }

// placedFile opens its file only when the size is announced (or at the first byte, size unknown).
type placedFile struct {
	place placeFunc
	path  string
	f     *os.File
}

func (p *placedFile) announce(size int64) error {
	if p.f != nil {
		return nil
	}
	path, err := p.place(size)
	if err != nil {
		var pr *placeRefusal
		if !errors.As(err, &pr) && !errors.Is(err, errSizeRead) {
			err = &placeRefusal{err}
		}
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	p.path, p.f = path, f
	return nil
}

func (p *placedFile) Write(b []byte) (int, error) {
	if p.f == nil {
		if err := p.announce(-1); err != nil {
			return 0, err
		}
	}
	return p.f.Write(b)
}

func (p *placedFile) discard() {
	if p.f != nil {
		_ = p.f.Close()
		_ = os.Remove(p.path)
		p.f = nil
	}
}

// probeMemberSize reads the unpacked size of binName from a tar.gz asset's header and stops the
// download there - a few KB of a 30 MB archive. -1 when the format carries no size up front.
func (u *Updater) probeMemberSize(ctx context.Context, asset Asset, binName string) (int64, error) {
	n := strings.ToLower(asset.Name)
	if !(strings.HasSuffix(n, ".tar.gz") || strings.HasSuffix(n, ".tgz")) {
		if isBareBinaryAsset(asset.Name) && asset.Size > 0 {
			return asset.Size, nil
		}
		return -1, nil
	}
	if u.Offline { // the demo catalogue's asset URLs lead nowhere
		return -1, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	size := int64(-1)
	_, err := u.streamAssetPlaced(ctx, asset, binName, func(s int64) (string, error) {
		size = s
		return "", errSizeRead
	}, false)
	if errors.Is(err, errSizeRead) && size >= 0 {
		return size, nil
	}
	if err == nil {
		err = errors.New("the archive did not name the binary's size")
	}
	return -1, err
}
