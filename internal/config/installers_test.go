//go:build !windows

package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every installer writes a default config.json where it finds none. Over a lost one that took the panel's
// password away; the copy goes first.
func TestInstallersTakeTheCopyBeforeTheDefaults(t *testing.T) {
	block := regexp.MustCompile(`(?m)^if \[ ! -s [^\n]*config\.json"? \] && [^\n]*\n(?:  [^\n]*\n)+fi\n`)
	for _, f := range []string{"install.sh", "openwrt/install.sh", "feed/postinst", "feed/postinst.apk", "feed/postinst.entware"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "packaging", f))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		at := block.FindStringIndex(text)
		if at == nil {
			t.Errorf("%s: the copy is not looked at", f)
			continue
		}
		if seeds := regexp.MustCompile(`cat > [^\n]*config\.json"? <<`).FindStringIndex(text); seeds == nil || seeds[0] < at[0] {
			t.Errorf("%s: the defaults are written first", f)
		}
		for _, tc := range []struct{ have, copy, want string }{{"", "copy", "copy"}, {"own", "copy", "own"}, {"", "", ""}} {
			etc := t.TempDir()
			script := "ETC='" + etc + "'\nok() { :; }\n" + strings.ReplaceAll(text[at[0]:at[1]], "/etc/wayhop", etc)
			for name, body := range map[string]string{"config.json": tc.have, "config.json.good": tc.copy} {
				if body != "" {
					if err := os.WriteFile(filepath.Join(etc, name), []byte(body), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if out, err := exec.Command("sh", "-c", script+"\nexit 0").CombinedOutput(); err != nil || len(out) > 0 {
				t.Fatalf("%s: %v\n%s", f, err, out)
			}
			got, _ := os.ReadFile(filepath.Join(etc, "config.json"))
			if string(got) != tc.want {
				t.Errorf("%s: with %+v the settings are %q", f, tc, got)
			}
			if st, err := os.Stat(filepath.Join(etc, "config.json")); err == nil && st.Mode().Perm() != 0o600 {
				t.Errorf("%s: mode %v", f, st.Mode())
			}
		}
	}
}
