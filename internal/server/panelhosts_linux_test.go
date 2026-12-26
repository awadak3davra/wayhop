package server

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// dnsmasq reads /tmp/hosts after it has given up root. Under the daemon's umask the panel's name came
// out as 0600, and the name never resolved (OpenWrt 25.12: "failed to load names ... Permission denied").
func TestPanelNameFileIsReadableByDnsmasq(t *testing.T) {
	prev := syscall.Umask(0o077) // as util.RestrictNewFiles leaves it in the daemon
	t.Cleanup(func() { syscall.Umask(prev) })
	h := &panelHosts{dir: t.TempDir()}
	if changed, err := h.sync([]string{"wayhop.lan"}, []net.IP{net.ParseIP("10.77.0.1")}); err != nil || !changed {
		t.Fatal(changed, err)
	}
	fi, err := os.Stat(filepath.Join(h.dir, panelHostsFile))
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("%v, %v", fi.Mode(), err)
	}
}
