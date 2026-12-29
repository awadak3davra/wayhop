package initserver

import (
	"fmt"
	"regexp"
	"strings"
)

// sbVerRe extracts a bare dotted version (x.y.z) and nothing else. UpdateSingBoxScript
// embeds ONLY this match into the remote shell, so a crafted version such as
// "1.2.3$(reboot)" or "1.2.3`id`" can never carry shell metacharacters into the %q'd
// VER= assignment (or the ${VER} download URL). Defense in depth: the HTTP handler also
// requires a parseable version, but the script builder must be safe for ANY caller — a
// digits-and-dots match cannot contain a shell-special character.
var sbVerRe = regexp.MustCompile(`\d+\.\d+\.\d+`)

// ServerBinary identifies a binary wayhop can version-check (and update) on a
// PROVISIONED server over SSH. Unlike the router's local engine Updater, these run on
// the remote VPS: sing-box is the VLESS-Reality endpoint core (GitHub-managed, so a
// latest-release comparison is meaningful), while AmneziaWG is an apt package (managed
// by the distro — we report its version and offer an apt upgrade, no GitHub compare).
type ServerBinary struct {
	Key     string `json:"key"`     // singbox | awg
	Name    string `json:"name"`    // display name
	Managed string `json:"managed"` // github | apt
	Repo    string `json:"repo,omitempty"`
	Marker  string `json:"-"` // WR_INSTALLED_<MARKER> the probe prints
}

// ServerBinaries is the set of remote binaries the Init Server panel manages. Kept
// small + matched to what provisioning actually installs (Reality=sing-box, AWG=apt).
var ServerBinaries = []ServerBinary{
	{Key: "singbox", Name: "sing-box", Managed: "github", Repo: "SagerNet/sing-box", Marker: "SINGBOX"},
	{Key: "awg", Name: "AmneziaWG", Managed: "apt", Marker: "AWG"},
}

// VersionCheckScript probes the installed version of each managed binary that is
// present on the server, plus the server arch and the curl availability needed for
// binary updates. It is read-only (no apt/network/mutate) and prints WR_* markers
// the daemon parses. Absent binaries are simply skipped.
func VersionCheckScript() string {
	return `#!/bin/sh
echo "WR_ARCH=$(uname -m 2>/dev/null)"
if command -v curl >/dev/null 2>&1; then echo "WR_CURL=1"; else echo "WR_CURL=0"; fi
if command -v sing-box >/dev/null 2>&1; then
  echo "WR_INSTALLED_SINGBOX=$(sing-box version 2>/dev/null | head -n1)"
fi
if _AWG_VER=$(dpkg-query -W -f='${Version}' amneziawg 2>/dev/null) && [ -n "$_AWG_VER" ]; then
  echo "WR_INSTALLED_AWG=$_AWG_VER"
elif command -v awg >/dev/null 2>&1; then
  echo "WR_INSTALLED_AWG=$(awg --version 2>/dev/null | head -n1)"
fi
echo "WR_VERCHECK_DONE=1"
`
}

// ExtractVersions parses the WR_INSTALLED_<MARKER> + WR_ARCH + WR_CURL markers into a
// map keyed by ServerBinary.Key plus "arch" (raw `uname -m`) and "curl" ("0"/"1").
// Missing binaries are absent from the map (the probe only prints markers it found).
func ExtractVersions(output string) map[string]string {
	out := map[string]string{}
	for _, ln := range strings.Split(output, "\n") {
		ln = strings.TrimSpace(ln)
		if v, ok := strings.CutPrefix(ln, "WR_ARCH="); ok {
			out["arch"] = strings.TrimSpace(v)
			continue
		}
		if v, ok := strings.CutPrefix(ln, "WR_CURL="); ok {
			out["curl"] = strings.TrimSpace(v)
			continue
		}
		for _, b := range ServerBinaries {
			if v, ok := strings.CutPrefix(ln, "WR_INSTALLED_"+b.Marker+"="); ok {
				out[b.Key] = strings.TrimSpace(v)
			}
		}
	}
	return out
}

// VerCheckRan reports whether the probe script reached the end (so an empty result is
// "nothing installed" rather than "the script never ran / SSH died mid-way").
func VerCheckRan(output string) bool { return strings.Contains(output, "WR_VERCHECK_DONE=1") }

// UpdateSingBoxScript replaces sing-box on the server with the given x.y.z release
// from the official GitHub download (HTTPS, upstream). The script resolves the server
// arch itself, backs up the current binary, swaps atomically, restarts the service,
// and prints WR_UPDATE_OK=<new version> on success. DESTRUCTIVE (brief endpoint drop).
func UpdateSingBoxScript(version string, mirrors ...string) string {
	return UpdateSingBoxScriptPinned(version, nil, mirrors...)
}

// UpdateSingBoxScriptPinned is UpdateSingBoxScript with the digests the router resolved for that
// release (a pin for another version is ignored). The server checks the tarball against the pin,
// else against the digest api.github.com gives for the tag, and refuses a binary it cannot check:
// the download may come through a mirror.
func UpdateSingBoxScriptPinned(version string, pin *SingBoxPin, mirrors ...string) string {
	// Sanitize: embed ONLY the extracted x.y.z, never the raw caller string, so no shell
	// metacharacters can reach the remote VER= assignment / download URL (command-injection
	// guard). An input with no valid x.y.z yields "" → the script's own `[ -n "$VER" ]`
	// guard aborts cleanly.
	clean := sbVerRe.FindString(version)
	return fmt.Sprintf(`#!/bin/sh
set -e
log(){ echo "[wayhop-update] $*"; }
%s
VER=%q
[ -n "$VER" ] || { echo "WR_UPDATE_ERR=no version"; exit 1; }
case "$(uname -m)" in
  x86_64|amd64) A=amd64;;
  aarch64|arm64) A=arm64;;
  armv7l|armv7*) A=armv7;;
  *) echo "WR_UPDATE_ERR=unsupported arch $(uname -m)"; exit 1;;
esac
URL="https://github.com/SagerNet/sing-box/releases/download/v${VER}/sing-box-${VER}-linux-${A}.tar.gz"
case "$A" in amd64) SUM="${SB_PIN_SHA_amd64:-}";; arm64) SUM="${SB_PIN_SHA_arm64:-}";; *) SUM="${SB_PIN_SHA_armv7:-}";; esac
[ -n "$SUM" ] || SUM=$(wr_sb_digest "$(curl -fsS "https://api.github.com/repos/SagerNet/sing-box/releases/tags/v${VER}" 2>/dev/null || true)" "sing-box-${VER}-linux-${A}.tar.gz")
[ ${#SUM} -eq 64 ] || { echo "WR_UPDATE_ERR=no sha256 for sing-box ${VER} (${A}): refusing a binary nobody can check"; exit 1; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
cd "$TMP"
log "downloading $URL"
wr_fetch "$URL" sb.tgz || { echo "WR_UPDATE_ERR=download failed"; exit 1; }
echo "${SUM}  sb.tgz" | sha256sum -c - >/dev/null 2>&1 || { echo "WR_UPDATE_ERR=the download does not match its sha256"; exit 1; }
tar -xzf sb.tgz
BIN=$(find . -type f -name sing-box | head -n1)
[ -n "$BIN" ] || { echo "WR_UPDATE_ERR=binary not in archive"; exit 1; }
DST=$(command -v sing-box || echo /usr/local/bin/sing-box)
if [ -f "$DST" ]; then
  # The rollback copy must be whole before the live binary is touched: a full disk used to leave it
  # short, and the failure path then installed that.
  cp -f "$DST" "$DST.wayhop.bak.new" && cmp -s "$DST" "$DST.wayhop.bak.new" && mv -f "$DST.wayhop.bak.new" "$DST.wayhop.bak" ||
    { rm -f "$DST.wayhop.bak.new"; echo "WR_UPDATE_ERR=could not keep a copy of the current sing-box (disk full?)"; exit 1; }
fi
# Next to the live binary, then renamed over it: a copy killed half way or cut by a full disk leaves
# the running version in place instead of a truncated one.
install -m 0755 "$BIN" "$DST.wayhop.new" && cmp -s "$BIN" "$DST.wayhop.new" && mv -f "$DST.wayhop.new" "$DST" ||
  { rm -f "$DST.wayhop.new"; echo "WR_UPDATE_ERR=could not write the new sing-box (disk full?)"; exit 1; }
# Confirm the SERVICE actually came back up — not merely that the new binary prints a
# version. A version bump whose config the new sing-box rejects would otherwise leave the
# endpoint DEAD while we report success. If it is not up, roll back to the backup binary,
# restart, and report the failure so the VPS keeps working.
sb_up() {
  if command -v systemctl >/dev/null 2>&1; then wr_steady sing-box; return; fi
  service sing-box restart 2>/dev/null || true
  sleep 2; pgrep -x sing-box >/dev/null 2>&1
}
if sb_up; then
  echo "WR_UPDATE_OK=$("$DST" version 2>/dev/null | head -n1)"
else
  log "sing-box did not come back up after update — rolling back"
  if [ -f "$DST.wayhop.bak" ]; then install -m 0755 "$DST.wayhop.bak" "$DST" || true; fi
  if sb_up; then echo "WR_UPDATE_ERR=sing-box did not restart after update; rolled back to the previous binary"
  else echo "WR_UPDATE_ERR=sing-box did not restart after update, nor with the previous binary put back; see journalctl -u sing-box on the server"; fi
  exit 1
fi
log "done"
`, mirrorFetchShell(mirrors)+updatePinShell(pin, clean)+sbDigestFromAPI+serverSteadyShell, clean)
}

// updatePinShell renders the digest lines of pin when it is for version, else nothing.
func updatePinShell(pin *SingBoxPin, version string) string {
	if pin == nil || version == "" || pin.Version != version {
		return ""
	}
	var b strings.Builder
	for _, line := range strings.Split(pin.shell(), "\n") {
		if strings.HasPrefix(line, "SB_PIN_SHA_") {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

// UpdateAWGScript upgrades the apt-managed AmneziaWG packages and reports the new
// version. apt decides the target; nothing is pinned.
const UpdateAWGScript = `#!/bin/sh
set -e
export DEBIAN_FRONTEND=noninteractive
log(){ echo "[wayhop-update] $*"; }
` + aptShell + `wr_apt update -qq
wr_apt install -y --only-upgrade amneziawg amneziawg-tools || wr_apt install -y --only-upgrade amneziawg-dkms amneziawg-tools
echo "WR_UPDATE_OK=$(dpkg-query -W -f='${Version}' amneziawg 2>/dev/null)"
`

// UpdateConfirmed reports whether an update script signalled success, and returns the
// new version it printed (after WR_UPDATE_OK=).
func UpdateConfirmed(output string) (ok bool, newVersion string) {
	for _, ln := range strings.Split(output, "\n") {
		if v, found := strings.CutPrefix(strings.TrimSpace(ln), "WR_UPDATE_OK="); found {
			return true, strings.TrimSpace(v)
		}
	}
	return false, ""
}

// UpdateScriptFor returns the install script for a server binary key (or "", false).
func UpdateScriptFor(key, version string, mirrors ...string) (string, bool) {
	switch key {
	case "singbox":
		return UpdateSingBoxScript(version, mirrors...), true
	case "awg":
		return UpdateAWGScript, true
	default:
		return "", false
	}
}
