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
		if base.memKnown && base.mem < uint64(lb)+memRestartFloor {
			return "", memRefusal(e.ID, base.mem, uint64(lb)+memRestartFloor)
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
		// The restart faults the new binary in while the daemon and the routing stay up.
		if sp.MemKnown && sp.MemAvail < sp.Binary+memRestartFloor {
			return "", &placeRefusal{memRefusal(e.ID, sp.MemAvail, sp.Binary+memRestartFloor)}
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
	v, verr := engineVersion(e, staged)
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
			if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
				return "", fmt.Errorf("remove the current %s to make room: %w", e.ID, err)
			}
			log.Printf("wayhop: %s: removed the current binary (%s) to make room for the new one (%s, %s free); no rollback copy is kept",
				e.ID, mb(sp.Credit), mb(sp.Binary), mb(sp.FlashFree))
		}
		if err := copyVerified(staged, tmp); err != nil {
			if sp.UseCredit {
				return "", fmt.Errorf("writing the new %s to %s failed after the old binary was removed to make room: %w — install it again", e.ID, u.BinDir, err)
			}
			return "", fmt.Errorf("write %s: %w", tmp, err)
		}
		_ = os.RemoveAll(stageDir)
		stageDir = ""
		if verr != nil { // it did not run from RAM: try it where it will run
			v, verr = engineVersion(e, tmp)
		}
	}
	if verr != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("downloaded %s but it %v — wrong arch or corrupt asset; the existing binary was left untouched, retry or install over SSH", e.ID, verr)
	}
	// TOCTOU re-check: the ownership gate ran BEFORE a download that can take minutes. If an admin ran
	// `opkg install`/`apk add` for this engine meanwhile, the rename below would clobber it.
	if err := u.engineManagedErr(e, "update"); err != nil {
		_ = os.Remove(tmp)
		return "", err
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
		return "", err
	}
	if v != "" {
		return v, nil // report the REAL running version, not just the release tag
	}
	return rel.Tag, nil
}

func memRefusal(id string, avail, need uint64) error {
	return fmt.Errorf("not enough free memory to install %s safely (~%d MiB free, need ~%d MiB) — free RAM or install over SSH", id, avail>>20, need>>20)
}
