package server

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// A binary that failed its probe was retried once a minute under the cache's lock, so every endpoint
// save, preview and Apply waited out the whole probe budget each time. The retry now runs in the
// background: the caller gets the last answer at once, and the next one once the retry answers.
func TestCoreVersionRetryDoesNotBlockTheCaller(t *testing.T) {
	s := subrefresh_server(t, "http://127.0.0.1:1")
	bin := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(bin, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := *s.cfg
	c.SingBox.Bin = bin
	c.Demo = false
	var calls atomic.Int32
	release := make(chan struct{})
	s.coreVersionOf = func(context.Context, string) (string, error) {
		if calls.Add(1) == 1 {
			return "", context.DeadlineExceeded
		}
		<-release
		return "sing-box version 1.14.3-extended-2.7.3\n", nil
	}
	if v := s.coreVersion(c); v != "" {
		t.Fatalf("first probe failed, got %q", v)
	}
	s.coreVer.mu.Lock()
	s.coreVer.failedAt = time.Now().Add(-2 * coreVersionRetry)
	s.coreVer.mu.Unlock()

	done := make(chan string, 1)
	go func() { done <- s.coreVersion(c) }()
	select {
	case v := <-done:
		if v != "" {
			t.Fatalf("before the retry answers: %q", v)
		}
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("the retry blocked the caller")
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if v := s.coreVersion(c); v != "" {
			if calls.Load() != 2 {
				t.Errorf("probes run: %d, want 2", calls.Load())
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the background retry's answer never arrived")
}
