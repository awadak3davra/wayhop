package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// A router with no sing-box must not dial the Clash API every 3s forever: the wait doubles up to
// the ceiling while the core is down and snaps back to the short interval once it runs.
func TestNextTrafficRetry(t *testing.T) {
	var got []time.Duration
	var d time.Duration
	for i := 0; i < 7; i++ {
		d = nextTrafficRetry(d, false)
		got = append(got, d)
	}
	want := []time.Duration{3 * time.Second, 6 * time.Second, 12 * time.Second, 24 * time.Second,
		48 * time.Second, 60 * time.Second, 60 * time.Second}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("down backoff = %v, want %v", got, want)
		}
	}
	if d = nextTrafficRetry(d, true); d != trafficRetryMin {
		t.Fatalf("core running after backoff: wait %v, want %v", d, trafficRetryMin)
	}
	if d = nextTrafficRetry(d, true); d != trafficRetryMin {
		t.Fatalf("core still running: wait %v, want %v", d, trafficRetryMin)
	}
}

// A backed-off wait ends within a poll of the core starting, so the dashboard graph comes back
// without waiting out the full minute.
func TestWaitTrafficRetryCoreStarts(t *testing.T) {
	var up atomic.Bool
	time.AfterFunc(30*time.Millisecond, func() { up.Store(true) })
	start := time.Now()
	waitTrafficRetry(context.Background(), 10*time.Second, false, up.Load, 5*time.Millisecond)
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("wait did not end when the core started: %v", el)
	}
}

func TestWaitTrafficRetryTimesOutAndCancels(t *testing.T) {
	start := time.Now()
	waitTrafficRetry(context.Background(), 40*time.Millisecond, false, func() bool { return false }, 5*time.Millisecond)
	if el := time.Since(start); el < 40*time.Millisecond {
		t.Fatalf("wait ended early with the core down: %v", el)
	}
	// While the core already runs, nothing polls it: the plain interval decides.
	calls := 0
	waitTrafficRetry(context.Background(), 20*time.Millisecond, true, func() bool { calls++; return true }, time.Millisecond)
	if calls != 0 {
		t.Fatalf("coreRunning polled %d times during a running-core wait", calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	waitTrafficRetry(ctx, 10*time.Second, false, func() bool { return false }, time.Second)
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("wait ignored a cancelled context: %v", el)
	}
}
