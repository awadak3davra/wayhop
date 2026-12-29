package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"wayhop/internal/netvpn"
)

// fakeUCI puts a uci on the PATH that writes down its arguments and its input, and says answer.
func fakeUCI(t *testing.T, answer string) (args, input func() string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX executable script")
	}
	dir := t.TempDir()
	body := "#!/bin/sh\necho \"$*\" >> '" + dir + "/args'\n[ \"$1\" != batch ] || cat >> '" + dir + "/input'\nprintf '" + answer + "' >&2\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "uci"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	read := func(name string) func() string {
		return func() string { b, _ := os.ReadFile(filepath.Join(dir, name)); return string(b) }
	}
	return read("args"), read("input")
}

// Every process on the router may read another's arguments, so a tunnel's keys reach uci on its input.
func TestOpenWrtTunnelKeysAreNoArguments(t *testing.T) {
	args, input := fakeUCI(t, "")
	private, shared, header := strings.Repeat("A", 43)+"=", strings.Repeat("B", 42)+"A=", strings.Repeat("C", 42)+"A="
	commands := netvpn.RenderUCIFrom(netvpn.AWGInterface{Name: "wr_1a2b3c4d", PrivateKey: private, Addresses: []string{"10.44.0.2/32"},
		Obfuscation: map[string]string{"header_protection_key": header, "jc": "4"},
		Peers:       []netvpn.AWGPeer{{PublicKey: strings.Repeat("D", 42) + "A=", PresharedKey: shared, Description: "it's", EndpointHost: "vpn.example.com", EndpointPort: 51820}}}, nil)
	for _, c := range commands {
		if _, err := (exactOpenWrtContextRunner{}).Run(context.Background(), "", "sh", "-c", c); err != nil {
			t.Fatalf("%s: %v", c, err)
		}
	}
	for name, key := range map[string]string{"private": private, "preshared": shared, "header protection": header} {
		if strings.Contains(args(), key) {
			t.Errorf("the %s key stands among uci's arguments", name)
		}
		if !strings.Contains(input(), "'"+key+"'\n") {
			t.Errorf("the %s key did not reach uci: %q", name, input())
		}
	}
	if want := "set network.wr_1a2b3c4d.private_key='" + private + "'\n"; !strings.HasPrefix(input(), want) {
		t.Errorf("uci was fed %q", input())
	}
	if got := strings.Count(input(), "\n"); got != 3 {
		t.Errorf("%d lines went to uci's input, want the three with keys: %q", got, input())
	}
	if n := strings.Count(args(), "\n"); n != len(commands) {
		t.Errorf("uci ran %d times for %d commands", n, len(commands))
	}
}

// "uci batch" exits 0 after a line it refused; only what it printed tells.
func TestOpenWrtKeyRefusedByUCIIsAnError(t *testing.T) {
	fakeUCI(t, `uci: Invalid argument\n`)
	_, err := (exactOpenWrtContextRunner{}).Run(context.Background(), "", "sh", "-c", "uci set network.gone.private_key='AAAA'")
	if !errors.Is(err, errExactOpenWrtOperation) {
		t.Fatalf("err = %v, want the refusal", err)
	}
	if err != nil && strings.Contains(err.Error(), "AAAA") {
		t.Fatalf("the error carries the key: %v", err)
	}
}

// A reload that waited for a starting router was cut off after 15 seconds, the Apply undone, and the message
// did not say why.
func TestExactOpenWrtReloadHasTimeAndATimeoutIsNamed(t *testing.T) {
	for _, reload := range netvpn.CommitCmds() {
		want := exactOpenWrtCommandTimeout
		if strings.HasSuffix(reload, " reload") {
			want = 45 * time.Second
		}
		if got := exactOpenWrtTimeout(reload); got != want {
			t.Errorf("%q may take %s, want %s", reload, got, want)
		}
	}
	for err, want := range map[error]string{
		errApplyHostCommandTimeout: "within 45s", errApplyHostCommandCanceled: "stopped with the Apply", errApplyHostCommandFailed: "operation failed",
	} {
		if got := exactOpenWrtFailure(err, exactOpenWrtReloadTimeout); !errors.Is(got, errExactOpenWrtOperation) || !strings.HasSuffix(got.Error(), want) {
			t.Errorf("%v reads %q, want the end %q", err, got, want)
		}
	}
}
