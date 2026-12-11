package initserver

import (
	"strings"
	"testing"
)

func TestKimiD17SingBoxUpdateSwapsAtomically(t *testing.T) {
	script := UpdateSingBoxScript("1.12.17")
	if strings.Contains(script, `install -m 0755 "$BIN" "$DST"`) {
		t.Fatal("the verified binary must be staged beside DST and renamed over it, not copied onto the running binary in place")
	}
}

func TestKimiD17SingBoxUpdateRequiresUsableBackup(t *testing.T) {
	script := UpdateSingBoxScript("1.12.17")
	if strings.Contains(script, `cp -f "$DST" "$DST.wayhop.bak" 2>/dev/null || true`) {
		t.Fatal("a failed or short rollback copy must abort before the live binary is replaced")
	}
}
