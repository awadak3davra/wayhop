package updater

import (
	"context"
	"fmt"
	"path/filepath"
	"time"
)

// fit.go answers "what would this install cost, and does it fit" BEFORE anything is downloaded.
//
// Install already refuses when the binary cannot fit (see Install's flash pre-flight and
// flashRefusal): the numbers are right and the message is actionable. What it cannot do is arrive in
// time. The operator learns the router is too small only after choosing a version and pressing
// Install, which on a 60 MiB overlay is the routine outcome rather than the edge case.
//
// So the same predicate is exported, reading the same asset the install would pick for this router's
// arch and the same free space from the same directory. It deliberately does NOT re-derive the rule:
// enoughFlashFor and peakInstallDisk are the install path's, so a page cannot promise what Install
// would refuse, and a change to the rule cannot leave the two disagreeing.

// InstallFit is the disk pre-flight for one version, answered without installing it.
type InstallFit struct {
	Version string `json:"version"`
	Asset   string `json:"asset,omitempty"`
	// Download is the asset's size on the wire. Need is what must be free on disk: an archive
	// inflates on the way out, so the two differ by up to 3x plus the staging margin.
	Download int64  `json:"download_bytes"`
	Need     uint64 `json:"need_bytes"`
	// Dir is where engine binaries actually land — the directory of the configured sing-box binary,
	// NOT the package manager's root. On a live Keenetic those are the same disk; they need
	// not be, and naming the wrong one would put a reassuring free-space figure next to a directory
	// the install never touches.
	Dir        string `json:"dir"`
	Avail      uint64 `json:"avail_bytes"`
	AvailKnown bool   `json:"avail_known"`
	// Fits is "the pre-flight would ALLOW this install", not "this was measured and fits". With
	// AvailKnown false it is true because the guard never blocks on a stat it could not take — so a
	// caller that renders a green "it fits" must check AvailKnown first, or it will report a
	// measurement that never happened.
	Fits bool `json:"fits"`
	// Shortfall is how many MiB must be freed before the install would be allowed. Zero when it fits,
	// or when the free space could not be measured — never a number invented from an unknown.
	ShortfallMiB uint64 `json:"shortfall_mib,omitempty"`
	// Mode "compressed" says the unpacked binary would not fit, so the gzip is kept on flash instead and
	// unpacked into RAM at each start: Need is then the gzip's, and the running binary costs its
	// unpacked size in RAM. Empty for an ordinary install.
	Mode string `json:"mode,omitempty"`
	// Refusal is what Install would answer where the flash is not the reason it would refuse (too
	// little free memory): the page shows it in place of advice about the flash.
	Refusal string `json:"refusal,omitempty"`
	// Space is the engine install's own plan: the binary's size (exact or estimated), where it is
	// staged, and whether the binary it replaces counts as room. Nil for a companion or WayHop itself.
	Space *EngineSpace `json:"space,omitempty"`
}

// Fit reports what installing `tag` of `e` would need on this router.
//
// The release metadata comes from the DIRECT GitHub API for the same reason Install uses it: a
// mirror does not get to define the size any decision is made on. A source-only engine (no prebuilt
// release) has no asset to measure and says so rather than reporting zeros.
func (u *Updater) Fit(ctx context.Context, e Engine, tag string) (InstallFit, error) {
	f := InstallFit{Version: tag, Dir: u.BinDir}
	if e.SourceOnly {
		return f, fmt.Errorf("%s has no prebuilt releases: %s", e.ID, e.Note)
	}
	e = EngineForTag(e, tag) // a fork tag is measured where the fork publishes it
	rel, err := u.releaseDirect(ctx, e, tag)
	if err != nil {
		return f, fmt.Errorf("lookup %s %s: %w", e.ID, tag, err)
	}
	asset := pickAssetFor(e, rel.Assets, u.Arch)
	if asset == nil {
		return f, fmt.Errorf("no %s asset for arch %q in %s %s", e.ID, u.Arch, e.ID, tag)
	}
	f.Version = rel.Tag
	f.Asset, f.Download = asset.Name, asset.Size
	if e.Companion == "" {
		// The plan Install makes, on the binary's exact size where the archive's first kilobytes name
		// it (the download stops there), else on the estimate Install itself would use.
		dst := filepath.Join(u.BinDir, e.BinName)
		size, perr := u.probeMemberSize(ctx, *asset, e.member())
		if perr != nil {
			size = -1
		}
		sp := planEngineSpace(withBinary(u.spaceInputs(dst, *asset), size, *asset))
		f.Need, f.Avail, f.AvailKnown, f.Fits = sp.Need, sp.FlashFree, sp.FlashKnown, sp.Fits
		f.ShortfallMiB = sp.Shortfall()
		// Install refuses on memory too, whatever the flash holds. Left out, the page promised an
		// install that the click then refused, which on a 128 MB router is the usual case.
		if sp.MemShort {
			f.Fits = false
			f.Refusal = memRefusal(e.ID, sp.MemAvail, sp.MemNeed).Error()
		}
		f.Space = &sp
		return f, nil
	}
	f.Need = peakInstallDisk(asset.Size, asset.Name, false)
	f.Avail, f.AvailKnown = u.availAt(u.BinDir) // the reading Install takes, seam included
	f.Fits = enoughFlashFor(f.Avail, f.AvailKnown, asset.Size, asset.Name, false)
	// A companion the unpacked binary would not fit can still be installed kept as its gzip - Install
	// makes the same choice, with the same numbers. The need reported is then the gzip's, fitting or not,
	// because that is the least that gets it installed.
	if !f.Fits && e.Companion != "" && !isBareBinaryAsset(asset.Name) {
		f.Need = compressedNeed(asset.Size)
		if f.Avail >= f.Need {
			f.Fits, f.Mode = true, "compressed"
		}
	}
	if f.AvailKnown && !f.Fits {
		f.ShortfallMiB = shortfallMiB(f.Avail, f.Need)
	}
	return f, nil
}

// SelfFit answers "would updating WayHop ITSELF fit here", with the same numbers SelfUpdate
// enforces — not the engine ones.
//
// Fit above measures an engine: it looks at u.BinDir (where sing-box lands) and passes
// withBackup=false. Neither is right for the daemon replacing its own binary, which stages beside
// the RUNNING executable and must also write a complete .bak — the rollback is mandatory, so its
// bytes are part of the peak.
//
// The panel needs this before it offers the button. Measured on a reference OpenWrt router (OpenWrt,
// /overlay 13 MiB free): a self-update there needs ~27 MiB, so the refusal is the routine outcome
// on that box, and until now it could only arrive after the click.
func (u *Updater) SelfFit(ctx context.Context, repo, tag, exePath string) (InstallFit, error) {
	dir := filepath.Dir(exePath)
	f := InstallFit{Version: tag, Dir: dir}
	if repo == "" {
		repo = DefaultSelfRepo
	}
	if !IsWayHopReleaseTag(tag) {
		return f, errNotWayHopTag(tag)
	}
	rel, err := u.releaseDirect(ctx, Engine{Repo: repo}, tag)
	if err != nil {
		return f, fmt.Errorf("lookup wayhop %s: %w", tag, err)
	}
	asset := selfAsset(rel.Assets, u.Arch)
	if asset == nil {
		return f, fmt.Errorf("no wayhop asset for arch %q in %s", u.Arch, tag)
	}
	f.Version = rel.Tag
	f.Asset, f.Download = asset.Name, asset.Size
	// SelfUpdate's own plan (selfspace.go): the new binary alone, because the rollback copy is a hard
	// link, against the free space plus what SelfUpdate removes first — the leftovers of interrupted
	// updates and the rollback copy this one supersedes. Avail reports that room, so the page's
	// "free there" and "needs" compare like with like; the estimate is the one the swap decides on
	// when it cannot stage in RAM, so the page never promises what the swap would refuse.
	_, leftovers := selfLeftovers(exePath, time.Now())
	p := u.planSelfSpace(exePath, unpackedBytes(asset.Size, asset.Name), leftovers)
	f.Need, f.Avail, f.AvailKnown = p.need, p.room, p.known
	f.Fits = p.fits()
	if f.AvailKnown && !f.Fits {
		f.ShortfallMiB = shortfallMiB(f.Avail, f.Need)
	}
	return f, nil
}
