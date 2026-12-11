//go:build !linux

package updater

// Off Linux nothing is known about who runs a file or which layer holds it, so no space is credited.
func exeInUse(path string) (inUse, known bool) { return false, false }

func onOverlayLower(path string) (lower, known bool) { return false, false }
