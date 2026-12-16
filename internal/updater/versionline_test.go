//go:build linux

package updater

import (
	"os"
	"path/filepath"
	"testing"
)

// A warning printed before the version line, with an x.y.z of its own, was read as the binary's
// version: the version line is read first now, the whole output only when it has none.
func TestBinaryVersionReadsTheVersionLine(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"WARN: kernel 5.15.0 lacks a feature\nsing-box version 1.14.9-extended-2.7.5\nEnvironment: go1.25": "1.14.9",
		"sing-box version 1.12.4\n":      "1.12.4",
		"Xray 1.8.24 (Xray, Penetrates)": "1.8.24",
	}
	i := 0
	for out, want := range cases {
		i++
		bin := filepath.Join(dir, "bin"+string(rune('0'+i)))
		if err := os.WriteFile(bin, []byte("#!/bin/sh\nprintf '%s\\n' \""+out+"\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		v, _, err := binaryRunnableOut(bin, []string{"version"})
		if err != nil || v != want {
			t.Errorf("%q: version %q, err %v; want %q", out, v, err, want)
		}
	}
}
