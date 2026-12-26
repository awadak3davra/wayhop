package updatetx

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The judge and both installers find the panel's address in config.json with a line of shell, and
// panel_tls has a "listen" of its own: an HTTPS-only port, where a plain probe gets no answer. Taking that
// one rolled back every healthy update of a router with such a port.
func TestShellReadsThePanelsOwnListen(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	conf := filepath.Join(t.TempDir(), "config.json")
	configs := map[string]string{
		"as WayHop writes it": "{\n  \"listen\": \"192.0.2.1:8088\",\n  \"panel_tls\": {\n    \"listen\": \":8443\"\n  }\n}\n",
		"on one line":         "{\"listen\":\"192.0.2.1:8088\",\"panel_tls\":{\"listen\":\":8443\"}}",
	}
	for file, re := range map[string]string{
		"verify.sh":                          "(?m)^LISTEN=\"\\$\\((.*)\\)\"$",
		"../../packaging/install.sh":         "(?m)^_listen_value\\(\\) \\{ (.*); \\}$",
		"../../packaging/openwrt/install.sh": "(?m)^_listen_value\\(\\) \\{ (.*); \\}$",
	} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(re).FindStringSubmatch(string(src))
		if m == nil {
			t.Fatalf("%s: no line that reads the listen address", file)
		}
		for name, body := range configs {
			if err := os.WriteFile(conf, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(sh, "-c", "CONF=\"$1\"; "+m[1], "sh", conf)
			out, err := cmd.Output()
			if got := strings.TrimSpace(string(out)); err != nil || got != "192.0.2.1:8088" {
				t.Errorf("%s, %s: %q (%v)", file, name, got, err)
			}
		}
	}
}
