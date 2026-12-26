package netvpn

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"testing"
)

// An answer that names no interface at all is not KeeneticOS's interface list: the router always has
// its own ports and bridge. ndmc can exit 0 without having run anything, and the RCI can answer with
// an empty object. Read as "no tunnels", it made every adopted tunnel one the router had deleted.
func TestDiscoverNDMRefusesAListWithNoInterface(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX executable script")
	}
	answer := "{}"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, answer) }))
	defer srv.Close()
	old := ndmRCIURL
	ndmRCIURL = srv.URL + "/rci/parse"
	defer func() { ndmRCIURL = old }()

	for name, script := range map[string]string{
		"ndmc prints nothing and exits 0": "exit 0\n",
		"ndmc prints a message, exits 0":  "echo 'ndmc: unable to update a window line size'\n",
		"ndmc cannot start":               "echo 'ndmc: initialization failure' >&2; exit 1\n",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(dir+"/ndmc", []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir)
		answer = "{}"
		if d := DiscoverAll(context.Background()); d.NDM || d.Err == nil {
			t.Errorf("%s, the RCI answers {}: NDM read %v, err %v; want a failed look", name, d.NDM, d.Err)
		}
		answer = rciShowInterface
		if d := DiscoverAll(context.Background()); !d.NDM || d.Err != nil || len(d.VPNs) != 2 {
			t.Errorf("%s, the RCI answers with the list: NDM read %v, err %v, %d tunnels; want 2", name, d.NDM, d.Err, len(d.VPNs))
		}
	}
}
