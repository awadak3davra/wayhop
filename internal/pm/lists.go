package pm

import (
	"os"
	"path/filepath"
	"strings"
)

// opkgConfs are the files that say where opkg keeps its package lists: OpenWrt's and Entware's.
var opkgConfs = []string{"/etc/opkg.conf", "/etc/opkg/*.conf", "/opt/etc/opkg.conf"}

// opkgHasLists says whether opkg has a package list at all. Without one it exits cleanly and offers the
// installed builds alone, which read as "up to date" on every OpenWrt router after a boot. A place that is
// not named, or cannot be read, counts as having some.
func opkgHasLists() bool {
	known := false
	for _, pattern := range opkgConfs {
		confs, _ := filepath.Glob(pattern)
		for _, conf := range confs {
			b, err := os.ReadFile(conf)
			if err != nil {
				return true
			}
			for _, line := range strings.Split(string(b), "\n") {
				f := strings.Fields(line)
				if len(f) < 3 || f[0] != "lists_dir" {
					continue
				}
				known = true
				files, err := os.ReadDir(f[2])
				if len(files) > 0 || err != nil && !os.IsNotExist(err) {
					return true
				}
			}
		}
	}
	return !known
}
