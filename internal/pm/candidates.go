package pm

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Rolling back to an older build is the one operation the two package managers genuinely differ on,
// and the difference has to be reported rather than papered over.
//
//	apk  — `apk add <pkg>=<version>` installs an exact feed version, so a rollback is one command.
//	opkg — `opkg install <pkg>` installs whatever the feed currently offers and has NO version pin.
//	       Rolling back means fetching that version's .ipk and installing the FILE, which is a
//	       different operation with different failure modes (a URL, a signature, a download).
//
// So InstallVersion answers with ErrNoVersionPin on opkg instead of silently installing the wrong
// build. A caller that offered the operator "roll back to 1.12.17" and then installed 1.13.4 would
// be worse than one that says it cannot.
var ErrNoVersionPin = errors.New("pm: this package manager cannot install a specific version")

// verTokenRe is the allow-list for a version handed to exec. Feed versions are digits, dots and a
// packaging suffix (1.12.17, 1.12.17-r1, 2.0.0_beta1). Anything else — a space, a slash, a shell
// metacharacter, an option-looking leading dash — is refused before it can reach argv.
var verTokenRe = regexp.MustCompile(`^[0-9][0-9A-Za-z._+~-]{0,63}$`)

// ValidVersion reports whether s is a safe version token to pass to the PM.
func ValidVersion(s string) bool { return verTokenRe.MatchString(s) }

// Candidate is one installable build of a package as the FEED reports it.
type Candidate struct {
	Version   string // as printed by the PM, packaging suffix included: "1.12.17-r1"
	Installed bool   // the PM says this exact build is the one on disk
	// Available says the build came from a configured package repository. apk prints the installed
	// database entry even when every repository index is missing, so Installed alone cannot answer
	// whether `apk add <pkg>` has anything to install. When apk prints the same version twice (one
	// repository row and one `[installed]` row), both flags are true after de-duplication.
	Available bool
}

// apkCandidates parses the lines of `apk list --available <pkg>`:
//
//	sing-box-1.12.17-r1 aarch64 {sing-box} (GPL-3.0-or-later) [installed]
//
// Interpolating the package name is necessary but NOT sufficient. The listing also returns sibling
// packages whose names extend it — sing-box-doc — and those start with the same "sing-box-"
// prefix, so cutting it leaves "doc-1.12.17-r1" and a docs package appears in the list as if it were
// a rollback target for the binary. The remainder must therefore begin with a DIGIT, which is what a
// version is and what "doc" is not. Caught by the test, not by the reasoning that wrote the line.
func apkCandidates(out, pkg string) []Candidate {
	var got []Candidate
	at := map[string]int{}
	prefix := pkg + "-"
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		rest, ok := strings.CutPrefix(ln, prefix)
		if !ok || rest == "" || rest[0] < '0' || rest[0] > '9' {
			continue
		}
		ver, _, _ := strings.Cut(rest, " ")
		ver = strings.TrimSpace(ver)
		if ver == "" {
			continue
		}
		// The tag says the build is on disk. Availability is a property of the LISTING — the caller
		// asked apk for the available set — so every line here is available, and one that also carries
		// the tag is the installed build being offered by the feed as well.
		installed := strings.Contains(ln, "[installed]")
		// apk can print ONE version on TWO lines — observed on the reference OpenWrt router, where the same version came
		// back tagged and untagged. Deduplicating by keeping the first line threw the tag away whenever
		// the untagged line came first, and nothing guarantees the order: the build already running
		// would then be offered as something to roll back TO, which is an action that changes nothing
		// dressed up as one that does. A version is installed if ANY line says so.
		if i, dup := at[ver]; dup {
			got[i].Installed = got[i].Installed || installed
			continue
		}
		at[ver] = len(got)
		got = append(got, Candidate{Version: ver, Installed: installed, Available: true})
	}
	return got
}

// opkgCandidates matches a line of `opkg list <pkg>`:
//
//	sing-box - 1.12.17-1 - A universal proxy platform
//
// opkg prints one line per package, so this normally yields a single candidate — which is exactly
// why a rollback cannot be expressed here: the feed offers what it offers.
func opkgCandidates(out, pkg string) []Candidate {
	var got []Candidate
	seen := map[string]bool{}
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		name, rest, ok := strings.Cut(ln, " - ")
		if !ok || strings.TrimSpace(name) != pkg {
			continue
		}
		ver, _, _ := strings.Cut(strings.TrimSpace(rest), " - ")
		ver = strings.TrimSpace(ver)
		if ver == "" || seen[ver] {
			continue
		}
		seen[ver] = true
		got = append(got, Candidate{Version: ver, Available: true})
	}
	return got
}

// ErrNoLists is Candidates' answer on a router that has no package lists: OpenWrt keeps them in RAM, so
// after a boot there are none.
var ErrNoLists = errors.New("package lists are unavailable; refresh them and retry")

// Candidates lists the builds the feed offers for pkg, newest first.
//
// This is what a rollback picker needs and what nothing here could answer before: the updater knew
// how to ask GitHub for tags, and nothing knew how to ask the package manager what IT has.
func (m Manager) Candidates(ctx context.Context, pkg string) ([]Candidate, error) {
	if !ValidPkgName(pkg) {
		return nil, fmt.Errorf("pm: refusing unsafe package name %q", pkg)
	}
	var out string
	var err error
	switch m.Kind {
	case Apk:
		// `--available` is the question being asked: which builds can this box INSTALL. Plain
		// `apk list` answers a different one — every build apk knows, the installed database
		// included — and the two used to be told apart by the `[installed]` tag, which turns out to
		// mean "this build is on disk" and not "this line came from the database".
		//
		// Measured on the reference OpenWrt router minutes after an upgrade: `apk list sing-box` prints ONE line,
		// `sing-box-1.13.21-r1 … [installed]`, while `apk policy sing-box` shows that same build
		// coming from both the installed database AND the OpenWrt repository. Reading the tag as
		// "not available" left the newest build in the feed marked unavailable, no candidate
		// available at all, and the panel announcing "no configured repository offers this package"
		// about a package the repository was offering — the ordinary up-to-date state of every
		// router whose installed build is the feed's current one.
		out, err = m.run(ctx, "apk", "list", "--available", pkg)
	case Opkg:
		if m.HasLists != nil && !m.HasLists() {
			return nil, ErrNoLists
		}
		out, err = m.run(ctx, "opkg", "list", pkg)
	default:
		return nil, fmt.Errorf("pm: no package manager detected")
	}
	if err != nil {
		return nil, fmt.Errorf("pm: listing %s: %w", pkg, err)
	}
	var got []Candidate
	if m.Kind == Apk {
		got = apkCandidates(out, pkg)
	} else {
		got = opkgCandidates(out, pkg)
	}
	sort.SliceStable(got, func(i, j int) bool { return newerVersion(got[i].Version, got[j].Version) })
	// apk exits zero while printing an installed-database row even when every configured repository
	// index is absent. Treating that answer as a healthy catalog is what made the panel offer an
	// update that could only reinstall the already-installed build. Keep the raw repository URLs out
	// of the API response (custom feeds can contain credentials) and return one actionable condition.
	// The warning alone does not say so: apk prints it for each missing index, and one dead custom feed
	// refused every install and update the other repositories offer. A build on top of the list that is
	// not the installed one can only have come from a repository.
	if m.Kind == Apk && strings.Contains(out, "WARNING: opening from cache") &&
		strings.Contains(out, "No such file or directory") && (len(got) == 0 || got[0].Installed) {
		return nil, ErrNoLists
	}
	return got, nil
}

// NewerVersion reports whether candidate sorts above installed using the package-version ordering
// used by Candidates. It is exported for the updater status DTO so UI state and rollback ordering
// cannot disagree about versions such as 1.12.17 and 1.9.4.
func NewerVersion(candidate, installed string) bool {
	if candidate == "" || installed == "" || candidate == installed {
		return false
	}
	return newerVersion(candidate, installed)
}

// CanPinVersion reports whether this manager can install a NAMED build. It is a property of the box,
// not of any particular request, which is why callers ask it before offering a choice: a rollback
// picker on a manager that cannot pin is a menu with nothing behind it, and the operator finds out
// only after choosing. `opkg install <pkg>` takes whatever the feed currently holds.
//
// One source for the answer: the planner's refusal and the endpoint that warns ahead of it both read
// this, so they cannot come to different conclusions about the same box.
func (m Manager) CanPinVersion() bool { return m.Kind == Apk }

// InstallVersion installs one exact build. See ErrNoVersionPin for why opkg refuses.
func (m Manager) InstallVersion(ctx context.Context, pkg, version string) (string, error) {
	if !ValidPkgName(pkg) {
		return "", fmt.Errorf("pm: refusing unsafe package name %q", pkg)
	}
	if !ValidVersion(version) {
		return "", fmt.Errorf("pm: refusing unsafe version %q", version)
	}
	switch m.Kind {
	case Apk:
		return m.RunPlanned(ctx, m.InstallVersionArgv(pkg, version))
	case Opkg:
		return "", ErrNoVersionPin
	default:
		return "", fmt.Errorf("pm: no package manager detected")
	}
}

// newerVersion orders two feed versions, digit group by digit group, so "1.12.17" sorts above
// "1.9.4" — which a plain string compare gets backwards, and which matters because the list it
// orders is what an operator picks a rollback target from.
func newerVersion(a, b string) bool {
	an, bn := verParts(a), verParts(b)
	for i := 0; i < len(an) || i < len(bn); i++ {
		var x, y int
		if i < len(an) {
			x = an[i]
		}
		if i < len(bn) {
			y = bn[i]
		}
		if x != y {
			return x > y
		}
	}
	return a > b // identical numerically: fall back to the raw token so the order is stable
}

var verPartRe = regexp.MustCompile(`\d+`)

func verParts(v string) []int {
	var out []int
	for _, s := range verPartRe.FindAllString(v, -1) {
		n, err := strconv.Atoi(s)
		if err != nil {
			// A group too long for int is not a version anyone ships; treat it as 0 rather than
			// letting the parse fail and the ordering become arbitrary.
			n = 0
		}
		out = append(out, n)
	}
	return out
}
