package server

import (
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ownerfiles.go: every file with a secret in it is written for its owner only, but one copied back by hand
// (scp, an unpacked archive) comes out readable by everyone, and WayHop runs programs as an unprivileged
// user. The mode is put right on the next write, and profile.json may not be written for months.

// ownerOnlyFiles are the names in the settings folder that hold a password, a token or a tunnel's key; what
// follows the name (.good, .bak, .damaged, a copy made by hand) holds the same.
var ownerOnlyFiles = []string{"config.json", "profile.json", "servers.json", "singbox.json", "remembered-browsers.json",
	"apply-state.json", "applied-snapshot.json"}

// ownerOnly takes other users' access to a file away and reports whether they had any. A link is left alone,
// and so is a file whose filesystem keeps no modes.
func ownerOnly(path string) bool {
	loose := func() (os.FileMode, bool) {
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() {
			return 0, false
		}
		return fi.Mode().Perm(), fi.Mode().Perm()&0o077 != 0
	}
	mode, yes := loose()
	if !yes || runtime.GOOS == "windows" {
		return false
	}
	if err := os.Chmod(path, mode&0o700); err != nil {
		log.Printf("settings folder: %v", err)
		return false
	}
	_, still := loose()
	return !still
}

// closeDataFiles puts the modes of the files with secrets right, at start.
func (s *Server) closeDataFiles() {
	cfg := s.config()
	if cfg.Path() == "" {
		return
	}
	dir := filepath.Dir(cfg.Path())
	var paths []string
	for _, name := range append([]string{filepath.Base(cfg.Path())}, ownerOnlyFiles...) {
		found, _ := filepath.Glob(filepath.Join(dir, name+"*"))
		paths = append(paths, found...)
	}
	folders := []string{filepath.Join(dir, applyBlobDirName)}
	if cfg.DataDir != "" {
		// Only the folder WayHop makes itself: one named in Settings may be shared on purpose.
		folders = append(folders, filepath.Join(cfg.DataDir, "backups"))
	}
	for _, d := range folders {
		found, _ := filepath.Glob(filepath.Join(d, "*.json*"))
		paths = append(paths, found...)
	}
	var said []string
	for _, p := range paths {
		if ownerOnly(p) {
			said = append(said, filepath.Base(p))
		}
	}
	if n := len(said); n > 0 {
		if n > 5 {
			said = append(said[:5], "…")
		}
		log.Printf("settings folder: %d files were readable by other users; now only by their owner: %s", n, strings.Join(said, ", "))
	}
}
