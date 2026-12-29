package pm

import (
	"os"
	"strings"
)

// apkWorld is where apk keeps what it was asked for; a test puts its own in place.
var apkWorld = "/etc/apk/world"

// apkKept reports whether apk was told to keep pkg at one build. A package added from a downloaded .apk is
// kept at that very file ("sing-box><Q1..."), and one added as pkg=version at that version. `apk upgrade`
// then changes nothing and exits 0.
func apkKept(pkg string) bool {
	b, _ := os.ReadFile(apkWorld)
	for _, f := range strings.Fields(string(b)) {
		rest, ok := strings.CutPrefix(f, pkg) // "pkg>=1.0" keeps nothing back
		if ok && rest != "" && (strings.ContainsRune("=<~", rune(rest[0])) || strings.HasPrefix(rest, "><")) {
			return true
		}
	}
	return false
}

// UpgradeSteps are the commands that move an installed package to the build the feed offers: UpgradeArgv, and
// before it, for a package apk keeps at one build, the command that lets it follow the feed again. Not
// `apk add -u`, which does both at once and upgrades the packages it depends on as well.
func (m Manager) UpgradeSteps(pkg string) [][]string {
	up := m.UpgradeArgv(pkg)
	switch {
	case len(up) == 0:
		return nil
	case m.Kept != nil && m.Kept(pkg):
		return [][]string{m.InstallArgv(pkg), up}
	}
	return [][]string{up}
}
