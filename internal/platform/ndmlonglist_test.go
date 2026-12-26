package platform

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
)

// `show interface` prints every interface the router has, with the peers of a WireGuard server: about
// a kilobyte each. A router with several Wi-Fi segments and such a server is past 64 KiB, and the
// probe then read as failed: every native capability of the router became unknown.
func TestProbeNDMReadsALongInterfaceList(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX executable script")
	}
	var list strings.Builder
	list.WriteString("Interface, name = \"Wireguard0\"\n   interface-name: Wireguard0\n             type: Wireguard\n        wireguard:\n")
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&list, "                 peer:\n               public-key: %043d=\n                   remote: 198.51.100.%d\n"+
			"              remote-port: 51820\n                  rxbytes: 123456789\n                  txbytes: 123456789\n"+
			"           last-handshake: 42\n                   online: yes\n", i, i%250)
	}
	if list.Len() < 65<<10 {
		t.Fatalf("the listing is only %d bytes", list.Len())
	}
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/list", []byte(list.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/ndmc", []byte("#!/bin/sh\nwhile IFS= read -r l; do echo \"$l\"; done < "+dir+"/list\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	old := ndmRCIURL
	srv := httptest.NewServer(http.NotFoundHandler()) // the RCI is no way round here
	defer srv.Close()
	ndmRCIURL = srv.URL
	defer func() { ndmRCIURL = old }()

	out, err := probeNDM(context.Background(), "show interface")
	if err != nil || !ndmHasInterfaceType(strings.ToLower(out), "wireguard") {
		t.Fatalf("a %d-byte interface list was read as %d bytes, %v", list.Len(), len(out), err)
	}
}
