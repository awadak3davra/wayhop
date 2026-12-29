package importer

import (
	"strings"
	"testing"
)

// A profile is somebody else's file: no input panics, and a directive that runs a program or reads a
// file of the router is not in what is stored.
func FuzzParseOpenVPN(f *testing.F) {
	const head = "client\ndev tun\nremote 198.51.100.10 1194 udp\n"
	for _, s := range []string{
		head + "<auth-user-pass>\nu\np\n</auth-user-pass>\n<connection>\nremote a 1 tcp\n</connection>\n<ca>\nx\n</ca>\n",
		head + "<ca>\nx\n</ca>\n", head + "up /bin/sh\nscript-security 2\nplugin /tmp/x.so\n<ca>\nx\n</ca>\n",
		head + "<ca>\nx\n</ca>\n<ca>\ny", head + "ca /etc/passwd\nauth-user-pass /etc/shadow\n", "remote [::1]:x 99999 tcp6\n\"\n'\\",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		e, err := parseOpenVPN(s)
		if err != nil || e == nil {
			return
		}
		fuzzimporter_storable(t, *e)
		for k := range e.Params {
			switch strings.ReplaceAll(k, "_", "-") {
			case "up", "down", "plugin", "script-security", "route-up", "ipchange", "tls-verify", "client-connect", "config":
				t.Fatalf("stored %q of %q", k, s)
			}
		}
	})
}
