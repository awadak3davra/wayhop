package core

import (
	"errors"
	"io/fs"
	"os"
)

// entwareHomes are the two places a sing-box can be on an Entware router: WayHop's own download goes to
// the first, which is also what a new config.json names, and Entware's package puts it in the second.
var entwareHomes = [2]string{"/opt/sbin/sing-box", "/opt/bin/sing-box"}

// Located is the file to run for a configured core path. It is that path, unless nothing is there and it
// is one of Entware's two places: then it is the other one, when a program is there. WayHop is installed
// before sing-box as a rule, so the config names a file the package manager then puts elsewhere, and the
// panel showed the core as installed while every Apply was refused. The config keeps its own path.
func Located(bin string) string {
	for i, home := range entwareHomes {
		if bin != home {
			continue
		}
		if _, err := os.Stat(bin); !errors.Is(err, fs.ErrNotExist) {
			return bin
		}
		other := entwareHomes[1-i]
		if st, err := os.Stat(other); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			return other
		}
	}
	return bin
}
