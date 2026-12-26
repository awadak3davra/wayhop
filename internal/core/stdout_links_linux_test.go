package core

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The core's output also goes to the daemon's stdout, which is the router's system log (logread): a
// list the core could not download stood there by its whole address, token included, while the panel's
// own log had it cut to the host.
func TestTheSystemLogGetsNoLinkTokens(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "sing-box")
	line := "FATAL start service: initial rule-set: Get \\\"https://lists.example.net/LinkToken-SeCrEt0047/a.srs?token=LinkToken-SeCrEt0047\\\": EOF"
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nprintf \"%s\" \"FATAL Get https://lists.example.net/LinkTok\"; sleep 0.2; printf \"%s\\n\" \"en-SeCrEt0047/b.srs: EOF\"\necho \""+line+"\"\necho last line\nexec sleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	real := os.Stdout
	os.Stdout = w
	t.Cleanup(func() { os.Stdout = real; _ = w.Close(); _ = r.Close() })
	s := New(bin, cfg)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	got := make(chan string, 1)
	go func() {
		var b strings.Builder
		buf := make([]byte, 512)
		for !strings.Contains(b.String(), "last line") {
			n, err := r.Read(buf)
			b.Write(buf[:n])
			if err == io.EOF || err != nil {
				break
			}
		}
		got <- b.String()
	}()
	select {
	case out := <-got:
		if strings.Contains(out, "eCrEt0047") {
			t.Errorf("the system log holds the link's token:\n%s", out)
		}
		if !strings.Contains(out, "https://lists.example.net/") || !strings.Contains(out, "last line") {
			t.Errorf("the lines themselves must stay:\n%s", out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no output reached stdout")
	}
}
