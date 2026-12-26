package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// The prefix of a tunnel's address is a route the config's author chose: none may take traffic no
// list sent to the tunnel, on the interface as elsewhere (util.TunnelAddr).
func TestAWGLinkUpGivesNoRouteToOtherNetworks(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	ip := filepath.Join(dir, "ip")
	if err := os.WriteFile(ip, []byte("#!/bin/sh\necho \"$@\" >> "+log+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	e := model.Endpoint{ID: "a", Params: map[string]any{"local_address": []any{"1.1.1.1/1", "198.51.100.1/1", "10.99.8.2/24", "127.0.0.9/9"}}}
	if err := awgLinkUp(ip, "awg-a", e, "1280"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(log)
	got := string(b)
	for _, want := range []string{"addr add 1.1.1.1/32 ", "addr add 198.51.100.1/32 ", "addr add 10.99.8.2/24 ", "addr add 127.0.0.9/32 "} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
}
