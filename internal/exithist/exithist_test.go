package exithist

import (
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

func TestSummaryWindows(t *testing.T) {
	h := New()
	// 1 MB every minute for two hours, then nothing for the last 30 minutes.
	for m := 0; m < 120; m++ {
		h.Add("vless-de", t0.Add(time.Duration(m)*time.Minute+5*time.Second), 1_000_000)
	}
	now := t0.Add(150 * time.Minute)
	s, ok := h.Summary("vless-de", now)
	if !ok {
		t.Fatal("no summary")
	}
	if s.M5.Bytes != 0 {
		t.Errorf("5 min = %d, want 0 (silent for 30 min)", s.M5.Bytes)
	}
	// The last hour is minutes 91..150 (the current one included): 29 of them carried 1 MB.
	if s.H1.Bytes != 29_000_000 {
		t.Errorf("1 h = %d, want 29000000", s.H1.Bytes)
	}
	if s.H24.Bytes != 120_000_000 {
		t.Errorf("24 h = %d, want 120000000", s.H24.Bytes)
	}
	if want := 1_000_000.0 / 60; s.H1.Peak != want {
		t.Errorf("1 h peak = %v, want %v", s.H1.Peak, want)
	}
	// 24 h covers only the time since the first byte (t0+5s).
	if want := 120_000_000.0 / (150*60 - 5); s.H24.Avg != want {
		t.Errorf("24 h avg = %v, want %v", s.H24.Avg, want)
	}
	if len(s.Minutes) != 60 || s.Minutes[28] != 1_000_000 || s.Minutes[29] != 0 {
		t.Errorf("minutes = %v", s.Minutes)
	}
	if s.Since != t0.Add(5*time.Second).UnixMilli() {
		t.Errorf("since = %d", s.Since)
	}
}

// A bucket from a previous lap of the ring is not counted as this one.
func TestOldLapIsNotCounted(t *testing.T) {
	h := New()
	h.Add("x", t0, 500)
	s, _ := h.Summary("x", t0.Add(25*time.Hour))
	if s.H24.Bytes != 0 || s.H1.Bytes != 0 || s.M5.Bytes != 0 {
		t.Errorf("a day-old byte is still counted: %+v", s)
	}
	h.Add("x", t0.Add(24*time.Hour+30*time.Second), 7) // same slots as t0, a day later
	s, _ = h.Summary("x", t0.Add(24*time.Hour+40*time.Second))
	if s.M5.Bytes != 7 || s.H24.Bytes != 7 {
		t.Errorf("the reused slot kept the old lap: %+v", s)
	}
}

func TestUnknownKeyAndEmptyKey(t *testing.T) {
	h := New()
	h.Add("", t0, 100)
	if _, ok := h.Summary("", t0); ok {
		t.Error("an empty key was stored")
	}
	if _, ok := h.Summary("nope", t0); ok {
		t.Error("an unknown key has a summary")
	}
	h.Add("idle", t0, 0)
	if s, ok := h.Summary("idle", t0.Add(time.Minute)); !ok || s.H1.Bytes != 0 {
		t.Errorf("a seen idle key: %+v %v", s, ok)
	}
}

func TestCapEvictsTheLongestIdle(t *testing.T) {
	h := New()
	for i := 0; i < MaxKeys; i++ {
		h.Add(fmt.Sprintf("k%03d", i), t0.Add(time.Duration(i)*time.Second), 1)
	}
	h.Add("k000", t0.Add(time.Hour), 1) // k000 is busy again; k001 is now the longest idle
	h.Add("new", t0.Add(time.Hour), 1)
	if len(h.Keys()) != MaxKeys {
		t.Fatalf("%d keys, cap %d", len(h.Keys()), MaxKeys)
	}
	if _, ok := h.Summary("k001", t0); ok {
		t.Error("k001 was the longest idle and should have gone")
	}
	if _, ok := h.Summary("k000", t0); !ok {
		t.Error("k000 was busy and was dropped")
	}
}

// The plan's bound: memory for 100 exits stays well under a megabyte.
func TestMemoryFor100Exits(t *testing.T) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	h := New()
	for i := 0; i < 100; i++ {
		for m := 0; m < 24*60; m += 7 {
			h.Add(fmt.Sprintf("exit-%d", i), t0.Add(time.Duration(m)*time.Minute), 1000)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	used := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if used > 600<<10 {
		t.Errorf("100 exits use %d KB, want under 600 KB", used>>10)
	}
	runtime.KeepAlive(h)
}

func TestConcurrentUse(t *testing.T) {
	h := New()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				k := fmt.Sprintf("k%d", (g*500+i)%200)
				h.Add(k, t0.Add(time.Duration(i)*time.Second), 10)
				h.Summary(k, t0.Add(time.Duration(i)*time.Second))
			}
		}(g)
	}
	wg.Wait()
	if n := len(h.Keys()); n > MaxKeys {
		t.Errorf("%d keys over the cap", n)
	}
}
