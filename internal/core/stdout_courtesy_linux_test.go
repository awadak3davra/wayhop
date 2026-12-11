package core

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The daemon's stdout stops taking writes (the terminal it was started from hung up, the reader of
// its log pipe died). The core's output went there first and the error went up to os/exec's copier,
// which stopped and closed the core's pipe: the core died of SIGPIPE at its next log line, on every
// start, with nothing in the panel's log.
func TestACoreOutlivesTheDaemonsDeadStdout(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nwhile :; do echo \"INFO still here\"; sleep 0.05; done\n"), 0o755); err != nil {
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
	_ = r.Close() // nobody reads: every write to w fails
	real := os.Stdout
	os.Stdout = w
	t.Cleanup(func() { os.Stdout = real; _ = w.Close() })

	s := New(bin, cfg)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	deadline := time.Now().Add(5 * time.Second)
	for len(s.LogLines()) < 5 && s.Alive() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !s.Alive() || len(s.LogLines()) < 5 {
		t.Fatalf("alive %v with %d log lines; want the core running and its output in the panel's log", s.Alive(), len(s.LogLines()))
	}
}
