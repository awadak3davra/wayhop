package updater

import (
	"fmt"
	"regexp"
	"strings"
)

// variant.go tells the sing-box builds apart.
//
// A community fork, sing-box-extended (github.com/shtorm-7/sing-box-extended), ships the same binary
// name with extra protocols and versions itself as "<upstream>-extended-<fork>": its 2.7.3 release
// reports "sing-box version 1.14.3-extended-2.7.3" and is tagged v1.14.3-extended-2.7.3. The updater
// read only the first x.y.z of that, saw vanilla 1.14.3, and offered upstream 1.14.5 as an "update" -
// which would have replaced the fork, and every outbound the operator built on it, with a core that
// does not have them (public issue #1).
//
// So the variant is part of the version: an update stays on the installed line, and moving between
// lines is a separate, confirmed choice (VariantSwitchError).

// VariantExtended is the Installed.Variant / Variant.Kind of the sing-box-extended fork.
const VariantExtended = "extended"

// ExtendedRepo is where the fork publishes its releases. Verified 2026-12-02: tags
// v<upstream>-extended-<fork>, linux tarballs named like upstream's with GitHub sha256 digests.
const ExtendedRepo = "shtorm-7/sing-box-extended"

// Variant is one sing-box version string read as the build it names.
type Variant struct {
	Kind string `json:"kind,omitempty"` // "" upstream, VariantExtended for the fork
	Base string `json:"base,omitempty"` // the upstream version it is built on, pre-release kept ("1.15.0-alpha.16")
	Fork string `json:"fork,omitempty"` // the fork's own version ("2.7.3"); "" upstream
}

const preRe = `(?:-(?:alpha|beta|rc)(?:\.?\d+)?)?`

var (
	// The "-extended" after the upstream version is what makes a build the fork's. Its own version is
	// read where it has one of any length ("2.7", "v2.7.3"): required to be exactly x.y.z, a fork
	// release numbered otherwise read as upstream sing-box, and upstream then replaced it as an update.
	extendedRe = regexp.MustCompile(`(\d+\.\d+\.\d+` + preRe + `)-extended(?:-v?(\d+(?:\.\d+)*` + preRe + `))?`)
	baseVerRe  = regexp.MustCompile(`\d+\.\d+\.\d+` + preRe)
)

// ParseVariant reads a version command's output or a release tag. "" yields the zero Variant.
func ParseVariant(s string) Variant {
	if m := extendedRe.FindStringSubmatch(s); m != nil {
		return Variant{Kind: VariantExtended, Base: m[1], Fork: m[2]}
	}
	return Variant{Base: baseVerRe.FindString(s)}
}

// IsFork reports whether this is a fork build rather than upstream.
func (v Variant) IsFork() bool { return v.Kind != "" }

// Raw is the version as the build prints it: "1.14.3-extended-2.7.3", or "1.14.5".
func (v Variant) Raw() string {
	if v.IsFork() && v.Fork != "" {
		return v.Base + "-" + v.Kind + "-" + v.Fork
	}
	if v.IsFork() {
		return v.Base + "-" + v.Kind
	}
	return v.Base
}

// versionLine is the line of a version command's output that names the build: the one that says
// "sing-box version", else the first. Only that line is read for the line of the build, since later
// ones carry other versions (the Go toolchain's), and a warning printed before it must not hide it.
func versionLine(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "sing-box version") {
			return strings.TrimSpace(l)
		}
	}
	return firstLine(out)
}

// Label is what the panel shows: "sing-box-extended 2.7.3 (sing-box 1.14.3)", or "sing-box 1.14.5".
func (v Variant) Label() string {
	if v.Base == "" {
		return ""
	}
	if v.IsFork() && v.Fork != "" {
		return fmt.Sprintf("sing-box-%s %s (sing-box %s)", v.Kind, v.Fork, v.Base)
	}
	if v.IsFork() {
		return fmt.Sprintf("sing-box-%s (sing-box %s)", v.Kind, v.Base)
	}
	return "sing-box " + v.Base
}

// VariantName names a line for a sentence: "upstream sing-box" or "sing-box-extended".
func VariantName(kind string) string {
	if kind == "" {
		return "upstream sing-box"
	}
	return "sing-box-" + kind
}

// CompareVariant is Compare across builds: whether latest is an UPDATE to current. A release of a
// different line is never one (newer=false, decided=true): it is a switch, offered separately. Within
// the fork its own version decides, the upstream base only breaking a tie.
func CompareVariant(current, latest string) (newer, decided bool) {
	c, l := ParseVariant(current), ParseVariant(latest)
	if l.Base == "" {
		return false, false
	}
	if c.Base != "" && c.Kind != l.Kind {
		return false, true
	}
	if !l.IsFork() || c.Base == "" {
		return Compare(c.Base, l.Base)
	}
	cf, ok1 := comparableVersion(c.Fork)
	lf, ok2 := comparableVersion(l.Fork)
	if !ok1 || !ok2 {
		return false, false
	}
	if cf != lf {
		for i := range lf {
			if cf[i] != lf[i] {
				return cf[i] < lf[i], true
			}
		}
	}
	return Compare(c.Base, l.Base)
}

// hasVariants reports whether an engine has more than one release line the updater knows.
func hasVariants(e Engine) bool { return e.ID == "sing-box" }

// LineEngine is e with its release source switched to the given line: the fork's repository for
// VariantExtended, e unchanged otherwise. The binary name, and so the file an install replaces, stays.
// The fork's "-compressed" (smaller, presumably UPX-packed) and "-purego" tarballs are left out: the
// panel picks the same plain/musl/glibc build it picks upstream.
func LineEngine(e Engine, kind string) Engine {
	if !hasVariants(e) || kind != VariantExtended {
		return e
	}
	e.Repo = ExtendedRepo
	e.Name = VariantName(kind)
	e.Skip = append(append([]string(nil), e.Skip...), "-compressed", "-purego")
	return e
}

// EngineForTag is the line a release tag belongs to: v1.14.6-extended-2.7.4 is the fork's.
func EngineForTag(e Engine, tag string) Engine {
	if !hasVariants(e) {
		return e
	}
	return LineEngine(e, ParseVariant(tag).Kind)
}

// VariantSwitchError refuses an install that would replace one sing-box line with the other unless
// the operator confirmed it. The panel turns it into a question.
type VariantSwitchError struct {
	Installed Variant
	Target    Variant
	Tag       string
}

func (e *VariantSwitchError) Error() string {
	return fmt.Sprintf("the installed core is %s; %s is %s, so installing it would replace %s rather than update it — confirm the switch to install it anyway",
		e.Installed.Label(), e.Tag, VariantName(e.Target.Kind), VariantName(e.Installed.Kind))
}

// InstallOptions are the operator's answers an install may need.
type InstallOptions struct {
	// ReplaceVariant confirms replacing the installed sing-box line with the other one.
	ReplaceVariant bool
}
