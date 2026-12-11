package updater

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

// installEngineRelease downloads asset, stages it where planEngineSpace says once its exact size is
// known, verifies it, and swaps it in. The binary replaced is kept as the rollback copy (EngineCommit /
// EngineRollback) unless its space was what made the new one fit.
func (u *Updater) installEngineRelease(ctx context.Context, e Engine, rel Release, asset Asset) (string, error) {
	dst := filepath.Join(u.BinDir, e.BinName)
	tmp := dst + ".new"
	base := u.spaceInputs(dst, asset)
	// Before downloading, refuse only what cannot fit however it is staged: the binary is at least
	// as large as its archive. The exact size is checked as soon as the archive names it.
	if lb := lowerBoundSize(asset); lb > 0 {
		if sp := planEngineSpace(withBinary(base, lb, asset)); !sp.Fits {
			sp.Exact, sp.AtLeast = false, true
			return "", engineSpaceRefusal(e.ID, u.BinDir, sp)
		}
		if sp := planEngineSpace(withBinary(base, lb, asset)); sp.MemShort {
			return "", memRefusal(e.ID, sp.MemAvail, sp.MemNeed)
		}
	}
	var sp EngineSpace
	stageDir := ""
	defer func() {
		if stageDir != "" {
			_ = os.RemoveAll(stageDir)
		}
	}()
	place := func(size int64) (string, error) {
		sp = planEngineSpace(withBinary(base, size, asset))
		if !sp.Fits {
			return "", &placeRefusal{engineSpaceRefusal(e.ID, u.BinDir, sp)}
		}
		if sp.MemShort {
			return "", &placeRefusal{memRefusal(e.ID, sp.MemAvail, sp.MemNeed)}
		}
		if sp.Stage == StageRAM {
			d, err := u.newRAMStage()
			if err != nil {
				return "", &placeRefusal{fmt.Errorf("stage %s in %s: %w", e.ID, u.stageBase(), err)}
			}
			stageDir = d
			return filepath.Join(d, e.BinName), nil
		}
		return tmp, nil
	}
	// Digest MANDATORY: this binary runs as root, so a missing, malformed or mismatched sha256 fails
	// the install closed, and a plaintext http:// mirror is refused for the transport. The digest
	// came from the DIRECT release lookup, an anchor no mirror chose.
	staged, err := u.streamAssetPlaced(ctx, asset, e.member(), place, true)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", asset.Name, err)
	}
	// Re-verify BEFORE swapping: the staged binary must execute on this arch. A wrong-arch/corrupt
	// asset can pass the digest yet fail to run, and the existing binary must then stay untouched.
	v, out, verr := engineVersionOut(e, staged)
	keep := "" // the binary removed for its room, held in RAM until the new one is in its place
	if sp.Stage == StageRAM {
		if verr != nil && sp.UseCredit {
			// It may be the temp dir (mounted noexec) rather than the binary, but the only other place
			// to try it is the flash, after the old binary has gone. Not on a guess.
			return "", fmt.Errorf("downloaded %s but it %v when run from %s; making room needs the current binary removed first, so nothing was changed — install over SSH", e.ID, verr, u.stageBase())
		}
		if err := u.engineManagedErr(e, "update"); err != nil { // TOCTOU, as below, before the flash is touched
			return "", err
		}
		if sp.UseCredit {
			// The plan is as old as the download, which can take minutes: the core may have been
			// started since (an Apply, the watchdog), and the flash may have filled. Removing the
			// binary cannot be undone, so what the plan counted on is measured again first.
			if err := u.recheckCredit(e, dst, &sp); err != nil {
				return "", err
			}
		}
		if sp.UseCredit {
			keep = u.keepOldInRAM(dst, filepath.Join(stageDir, e.BinName+".old"))
			if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
				return "", fmt.Errorf("remove the current %s to make room: %w", e.ID, err)
			}
			held := "RAM cannot hold it beside the new one, so a failed write leaves none"
			if keep != "" {
				held = "it is held in RAM until the new one is written"
			}
			log.Printf("wayhop: %s: removed the current binary (%s) to make room for the new one (%s, %s free); %s; no rollback copy is kept",
				e.ID, mb(sp.Credit), mb(sp.Binary), mb(sp.FlashFree), held)
		}
		if err := copyVerified(staged, tmp); err != nil {
			if sp.UseCredit {
				if putBack(keep, dst) {
					return "", fmt.Errorf("writing the new %s to %s failed (%w); the current binary, removed to make room, was put back and nothing changed", e.ID, u.BinDir, err)
				}
				return "", fmt.Errorf("writing the new %s to %s failed after the old binary was removed to make room: %w — install it again", e.ID, u.BinDir, err)
			}
			return "", fmt.Errorf("write %s: %w", tmp, err)
		}
		_ = os.Remove(staged) // what RAM still holds, if anything, is the binary to put back
		if keep == "" {
			_ = os.RemoveAll(stageDir)
			stageDir = ""
		}
		if verr != nil { // it did not run from RAM: try it where it will run
			v, out, verr = engineVersionOut(e, tmp)
		}
	}
	if verr != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("downloaded %s but it %v — wrong arch or corrupt asset; the existing binary was left untouched, retry or install over SSH", e.ID, verr)
	}
	// TOCTOU re-check: the ownership gate ran BEFORE a download that can take minutes. If an admin ran
	// `opkg install`/`apk add` for this engine meanwhile, the rename below would clobber it.
	if err := u.engineManagedErr(e, "update"); err != nil {
		// With the current binary already removed for its room, dropping the new one too would leave
		// none. It goes in unless a binary has appeared at the path meanwhile (a package install).
		if _, serr := os.Lstat(dst); !sp.UseCredit || serr == nil {
			_ = os.Remove(tmp)
			return "", err
		}
		log.Printf("wayhop: %s: %v; the current binary was already removed to make room, so the new one is installed all the same", e.ID, err)
	}
	// The binary about to be replaced stays reachable under a second name until the caller has seen
	// the engine start on the new one (EngineCommit), or puts it back (EngineRollback). A hard link:
	// no flash beyond what the two binaries already hold. Best effort.
	prev := enginePrev(u.BinDir, e)
	if !sp.UseCredit {
		if err := os.Link(dst, prev); err != nil && !os.IsNotExist(err) {
			log.Printf("wayhop: %s: the binary being replaced could not be kept for a rollback: %v", e.ID, err)
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		_ = os.Remove(prev)
		if sp.UseCredit && putBack(keep, dst) {
			return "", fmt.Errorf("installing the new %s failed (%w); the current binary, removed to make room, was put back and nothing changed", e.ID, err)
		}
		return "", err
	}
	// Report the REAL running version, not just the release tag. For an engine with more than one
	// line that is the whole of it: a fork build read as its first x.y.z is the upstream version it is
	// built on, which the Components row then showed and compared with the fork's tag, so the update
	// just installed stayed on offer.
	if hasVariants(e) {
		if vr := ParseVariant(versionLine(out)); vr.Base != "" {
			return vr.Raw(), nil
		}
	}
	if v != "" {
		return v, nil
	}
	return rel.Tag, nil
}

// recheckCredit measures again what a plan that removes the current binary first was made on, and
// refuses when it no longer holds: nothing has been changed yet. Where the flash now has room for
// both, the plan stops using the credit and the binary stays, kept for a rollback as usual.
func (u *Updater) recheckCredit(e Engine, dst string, sp *EngineSpace) error {
	free, known := u.availAt(filepath.Dir(dst))
	credit, why := u.replaceCredit(dst)
	switch {
	case known && free >= sp.Need:
		sp.UseCredit, sp.FlashFree = false, free
		return nil
	case known && credit > 0 && free+credit >= sp.Need:
		sp.FlashFree, sp.Credit = free, credit
		return nil
	case !known:
		why = "the free space in " + filepath.Dir(dst) + " could not be measured again"
	case why == "":
		why = fmt.Sprintf("removing it would leave %s free in %s, and %s is needed", mb(free+credit), filepath.Dir(dst), mb(sp.Need))
	}
	return fmt.Errorf("downloaded %s but did not install it: the new binary fits only with the current one removed first, and that can no longer be counted on: %s — nothing was changed; retry, or install over SSH", e.ID, why)
}

// keepOldInRAM copies the binary about to be removed for its room to the staging directory, when RAM
// holds it beside the new one, and returns where; "" when it does not, and the install then goes on
// with no way back from a failed write, as it always did.
func (u *Updater) keepOldInRAM(dst, to string) string {
	fi, err := os.Stat(dst)
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	size := uint64(fi.Size())
	if free, known := u.availAt(u.stageBase()); !known || free < size+ramStageSlack {
		return ""
	}
	if mem, known := availMemBytes(); known && mem < size+memRestartFloor {
		return ""
	}
	if err := copyVerified(dst, to); err != nil {
		return ""
	}
	return to
}

// putBack restores the binary kept in RAM, when one was kept and nothing has taken its place.
func putBack(keep, dst string) bool {
	if keep == "" {
		return false
	}
	if _, err := os.Lstat(dst); err == nil {
		return false
	}
	return copyVerified(keep, dst) == nil
}

func memRefusal(id string, avail, need uint64) error {
	return fmt.Errorf("not enough free memory to install %s safely (~%d MiB free, need ~%d MiB) — free RAM or install over SSH", id, avail>>20, need>>20)
}
