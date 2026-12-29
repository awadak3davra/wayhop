package initserver

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// HardenKeysScript generates a fresh ed25519 SSH keypair ON THE SERVER, installs
// the public key into the target user's authorized_keys, and prints the private
// key (base64) so wayhop can hand it back for the user to download. It does NOT touch
// password auth — that is a separate, gated step (HardenLockdownScript) run only
// after the user has saved the key and key-auth is confirmed working.
func HardenKeysScript(user string) string {
	if user == "" {
		user = "root"
	}
	return fmt.Sprintf(`#!/bin/sh
set -e
log() { echo "[wayhop-harden] $*"; }
TARGET_USER=%q
HOME_DIR=$(getent passwd "$TARGET_USER" 2>/dev/null | cut -d: -f6)
[ -n "$HOME_DIR" ] || HOME_DIR="$HOME"
log "installing key for $TARGET_USER ($HOME_DIR)"
mkdir -p "$HOME_DIR/.ssh"; chmod 700 "$HOME_DIR/.ssh"
TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT INT TERM
KF="$TMPD/key"
ssh-keygen -t ed25519 -N '' -C 'wayhop-managed' -f "$KF" >/dev/null
AK="$HOME_DIR/.ssh/authorized_keys"
touch "$AK"
# Only added to: the file is what lets everyone else in, and a rewrite a full disk cuts short would lock them
# out. A last line without an end would take the new key into its comment.
[ -z "$(tail -c 1 "$AK")" ] || echo >> "$AK"
cat "$KF.pub" >> "$AK"
chmod 600 "$AK"
chown -R "$TARGET_USER" "$HOME_DIR/.ssh" 2>/dev/null || true
echo "WR_SSH_PUB=$(cat "$KF.pub")"
echo "WR_SSH_KEY_B64=$(base64 -w0 < "$KF" 2>/dev/null || base64 < "$KF" | tr -d '\n')"
log "key installed into authorized_keys"
`, user)
}

// HardenLockdownScript switches every password sign-in of sshd off, checks what sshd then has in force,
// and reloads it. DESTRUCTIVE: only safe once a working key is installed and saved.
//
// Three settings ask for the same password: PasswordAuthentication, and keyboard-interactive under its
// new and its old name (through PAM). sshd takes the first value it reads, so the block goes to the top
// of the file, before an Include or a Match, and into a drop-in that sorts before cloud-init's. A config
// sshd refuses, or one that leaves a password on, is put back as it was.
const HardenLockdownScript = `#!/bin/sh
set -e
log() { echo "[wayhop-harden] $*"; }
SSHD=/etc/ssh/sshd_config
DROP=/etc/ssh/sshd_config.d/00-wayhop-hardening.conf
[ -f "$SSHD" ] || { echo "WR_HARDEN_ERR=no sshd_config"; exit 1; }
cp -p "$SSHD" "$SSHD.wayhop.bak"
back() { cat "$SSHD.wayhop.bak" > "$SSHD"; rm -f "$DROP"; echo "WR_HARDEN_ERR=$1"; exit 1; }
for o in PasswordAuthentication KbdInteractiveAuthentication ChallengeResponseAuthentication; do
  sed -i "s/^[[:space:]]*$o[[:space:]=].*/$o no/" "$SSHD"
done
sed -i 's/^[[:space:]]*PubkeyAuthentication[[:space:]=].*/PubkeyAuthentication yes/' "$SSHD"
if ! grep -q '^# WayHop: key-only sign-in' "$SSHD"; then
  printf '# WayHop: key-only sign-in\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication no\nPubkeyAuthentication yes\n' > "$SSHD.wr"
  cat "$SSHD" >> "$SSHD.wr"
  cat "$SSHD.wr" > "$SSHD"
  rm -f "$SSHD.wr"
fi
if [ -d /etc/ssh/sshd_config.d ]; then
  printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication no\nPubkeyAuthentication yes\n' > "$DROP"
fi
BIN=$(command -v sshd || echo /usr/sbin/sshd)
if [ -x "$BIN" ]; then
  "$BIN" -t || back "sshd config test failed"
  EFF=$("$BIN" -T 2>/dev/null | tr 'A-Z' 'a-z') || EFF=""
  if printf '%s\n' "$EFF" | grep -qE '^(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication) yes'; then
    back "sshd still accepts a password with these settings"
  fi
fi
if ! ( systemctl reload sshd || systemctl reload ssh || service ssh reload || service sshd reload || rc-service sshd reload || kill -HUP "$(cat /run/sshd.pid)" ) >/dev/null 2>&1; then
  log "sshd could not be told to reload; a server that starts sshd per connection needs none"
fi
echo "WR_HARDEN_OK=1"
log "password auth disabled; pubkey auth enforced"
`

// ExtractSSHKey pulls the private key (decoded from WR_SSH_KEY_B64) and the
// public key (WR_SSH_PUB) the harden-keys script printed.
func ExtractSSHKey(output string) (priv, pub string) {
	for _, ln := range strings.Split(output, "\n") {
		ln = strings.TrimSpace(ln)
		if v, ok := strings.CutPrefix(ln, "WR_SSH_KEY_B64="); ok {
			if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v)); err == nil {
				priv = string(b)
			}
		}
		if v, ok := strings.CutPrefix(ln, "WR_SSH_PUB="); ok {
			pub = strings.TrimSpace(v)
		}
	}
	return priv, pub
}

// LockdownConfirmed reports whether the lockdown script signalled success.
func LockdownConfirmed(output string) bool {
	return strings.Contains(output, "WR_HARDEN_OK=1")
}
