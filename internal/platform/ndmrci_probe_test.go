package platform

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"

	"wayhop/internal/ndmrci"
)

// `show version` and `show interface` as the router's RCI answers them (shape from a live router on
// KeeneticOS 5.2.1, trimmed).
const (
	rciShowVersion = `{"release":"5.02.C.1.0-1","sandbox":"preview","title":"5.2.1","arch":"aarch64",
	 "ndm":{"exact":"0-dcc2c52","cdate":"3 Dec 2026"},
	 "ndw":{"features":"wifi5ghz,hwnat","components":"acl,base,ipsec,l2tp,ppe,wireguard,openvpn"},
	 "hw_type":"router"}`
	rciShowInterfaceWG = `{"interface":{"Wireguard0":{"id":"Wireguard0","interface-name":"Wireguard0","type":"Wireguard","link":"up"}}}`
)

// The capability decision reads the RCI's answer, once rendered, as it reads ndmc's.
func TestDecideKeeneticReadsRCIRendering(t *testing.T) {
	ver, _, err := ndmrci.Text([]byte(rciShowVersion))
	if err != nil {
		t.Fatal(err)
	}
	iface, _, err := ndmrci.Text([]byte(rciShowInterfaceWG))
	if err != nil {
		t.Fatal(err)
	}
	caps := decideKeenetic(hostInputs{ndmcVersion: ver, ndmcInterface: iface})
	if caps.FirmwareRelease != "5.02.C.1.0-1" {
		t.Errorf("FirmwareRelease = %q\nrendered:\n%s", caps.FirmwareRelease, ver)
	}
	for _, proto := range []string{"wireguard", "amneziawg", "ipsec", "l2tp"} {
		if !caps.Native[proto] {
			t.Errorf("Native[%s] = false from the RCI's answer", proto)
		}
	}
	if caps.Accel.Kind != "ppe" {
		t.Errorf("Accel = %+v", caps.Accel)
	}
}

// An ndmc that cannot start no longer costs the router its native protocols: probeNDM reads the
// router's RCI instead. A missing ndmc (not KeeneticOS) is left alone.
func TestProbeNDMFallsBackToRCI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX executable script")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\nprintf 'ndm: ndmc: system failed [0xcffd0063].\\nndmc: initialization failure.\\n' >&2\nexit 1\n"
	if err := os.WriteFile(dir+"/ndmc", []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		asked = append(asked, string(body))
		io.WriteString(w, rciShowVersion)
	}))
	defer srv.Close()
	old := ndmRCIURL
	ndmRCIURL = srv.URL + "/rci/parse"
	defer func() { ndmRCIURL = old }()

	out, err := probeNDM(context.Background(), "show version")
	if err != nil || !strings.Contains(out, "release: 5.02.C.1.0-1") {
		t.Fatalf("probeNDM = %q, %v", out, err)
	}
	if len(asked) != 1 || !strings.Contains(asked[0], `"parse":"show version"`) {
		t.Errorf("RCI was asked %q", asked)
	}

	t.Setenv("PATH", t.TempDir()) // no ndmc at all
	asked = nil
	if _, err := probeNDM(context.Background(), "show version"); err == nil || len(asked) != 0 {
		t.Errorf("a host without ndmc was probed through RCI: err %v, asked %q", err, asked)
	}
}
