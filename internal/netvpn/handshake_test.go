package netvpn

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestLastHandshake(t *testing.T) {
	for _, c := range []struct {
		out  string
		want int64 // 0 never, -1 not known
	}{
		{"K1=\t1700000000\n", 1700000000},
		{"K1=\t1700000000\nK2=\t1700000500\nK3=\t0\nK4=\t1700000100\n", 1700000500},
		{"K1=\t0\n", 0},
		{"", -1},
		{"Unable to access interface\n", -1},
	} {
		at, ok := parseHandshakes(c.out)
		if ok != (c.want >= 0) || at.IsZero() != (c.want <= 0) || c.want > 0 && at.Unix() != c.want {
			t.Errorf("%q: %v %v, want %d", c.out, at, ok, c.want)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir := t.TempDir()
	for bin, knows := range map[string]string{"wg": "wg0", "awg": "awg0"} {
		script := "#!/bin/sh\n[ \"$1 $2\" = 'show " + knows + "' ] || exit 1\ncase $3 in latest-handshakes) printf 'K=\\t1700000000\\n';; transfer) printf 'K=\\t148\\t9\\nL=\\t2\\t9\\n';; *) exit 1;; esac\n"
		if err := os.WriteFile(filepath.Join(dir, bin), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/bin:/usr/bin")
	for iface, want := range map[string]bool{"wg0": true, "awg0": true, "tun0": false, "all": false, "-x": false, "": false} {
		if at, rx, ok := LastHandshake(context.Background(), iface); ok != want || ok && (!at.Equal(time.Unix(1700000000, 0)) || rx != 150) {
			t.Errorf("%q: %v %d %v, want %v", iface, at, rx, ok, want)
		}
	}
}
