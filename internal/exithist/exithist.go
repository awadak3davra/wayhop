// Package exithist keeps how much traffic each exit carried over the last day, in RAM only: one
// bucket per minute for the last hour and one per ten minutes for the last 24 hours. Nothing is
// written to flash; a restart starts the history over, and a summary says from when it counts.
//
// Memory is bounded: a key holds 204 buckets of 16 bytes (about 3.3 KB), and at most MaxKeys keys
// are kept (about 530 KB at the cap; 100 exits take about 330 KB). Past the cap the key that has
// gone longest without traffic is dropped.
package exithist

import (
	"sort"
	"sync"
	"time"
)

const (
	minuteMs  = int64(60 * 1000)
	tenMinMs  = 10 * minuteMs
	minutes   = 60  // one hour of minute buckets
	tenMins   = 144 // one day of ten-minute buckets
	hourMs    = minutes * minuteMs
	dayMs     = tenMins * tenMinMs
	fiveMinMs = 5 * minuteMs
)

// MaxKeys bounds how many exits are tracked at once.
const MaxKeys = 160

type bucket struct {
	start int64 // unix ms at the start of the bucket; 0 = never used
	bytes int64
}

type series struct {
	min   [minutes]bucket
	ten   [tenMins]bucket
	first int64 // unix ms of the first traffic counted
	last  int64 // unix ms of the latest traffic counted
}

// History is safe for concurrent use. The zero value is not usable; call New.
type History struct {
	mu   sync.Mutex
	keys map[string]*series
	max  int
}

// New returns an empty History capped at MaxKeys keys.
func New() *History { return &History{keys: map[string]*series{}, max: MaxKeys} }

// Add counts n bytes carried by key at time t. A non-positive n only marks the key as seen.
func (h *History) Add(key string, t time.Time, n int64) {
	if key == "" {
		return
	}
	ms := t.UnixMilli()
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.keys[key]
	if s == nil {
		if len(h.keys) >= h.max {
			h.evictLocked()
		}
		s = &series{first: ms}
		h.keys[key] = s
	}
	s.last = ms
	if n <= 0 {
		return
	}
	m := ms - ms%minuteMs
	b := &s.min[(m/minuteMs)%minutes]
	if b.start != m {
		*b = bucket{start: m}
	}
	b.bytes += n
	tm := ms - ms%tenMinMs
	b = &s.ten[(tm/tenMinMs)%tenMins]
	if b.start != tm {
		*b = bucket{start: tm}
	}
	b.bytes += n
}

// evictLocked drops the key with the oldest last traffic.
func (h *History) evictLocked() {
	var oldK string
	var oldT int64
	for k, s := range h.keys {
		if oldK == "" || s.last < oldT || (s.last == oldT && k < oldK) {
			oldK, oldT = k, s.last
		}
	}
	delete(h.keys, oldK)
}

// Window is the traffic of one span ending now.
type Window struct {
	Bytes int64   `json:"bytes"`
	Avg   float64 `json:"avg"`  // bytes per second over the part of the span the history covers
	Peak  float64 `json:"peak"` // bytes per second of the busiest bucket: a minute, or ten for 24 h
}

// Summary is what the panel shows for one exit.
type Summary struct {
	Since   int64   `json:"since"` // unix ms the history for this exit starts (a restart resets it)
	M5      Window  `json:"m5"`
	H1      Window  `json:"h1"`
	H24     Window  `json:"h24"`
	Minutes []int64 `json:"minutes"` // bytes per minute, oldest first, the last 60 minutes
}

// Summary reports key's traffic as of now. ok is false when key has no history.
func (h *History) Summary(key string, now time.Time) (Summary, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.keys[key]
	if s == nil {
		return Summary{}, false
	}
	ms := now.UnixMilli()
	cur := ms - ms%minuteMs
	out := Summary{Since: s.first, Minutes: make([]int64, minutes)}
	for i := 0; i < minutes; i++ {
		start := cur - int64(minutes-1-i)*minuteMs
		if b := s.min[(start/minuteMs)%minutes]; b.start == start {
			out.Minutes[i] = b.bytes
		}
	}
	out.M5 = windowOf(out.Minutes[minutes-5:], minuteMs, fiveMinMs, ms, s.first)
	out.H1 = windowOf(out.Minutes, minuteMs, hourMs, ms, s.first)
	tens := make([]int64, tenMins)
	curT := ms - ms%tenMinMs
	for i := 0; i < tenMins; i++ {
		start := curT - int64(tenMins-1-i)*tenMinMs
		if b := s.ten[(start/tenMinMs)%tenMins]; b.start == start {
			tens[i] = b.bytes
		}
	}
	out.H24 = windowOf(tens, tenMinMs, dayMs, ms, s.first)
	return out, true
}

// windowOf sums buckets of width w. The average divides by the time the span covers since first,
// so an exit tracked for ten minutes does not read as a day of near-silence. The peak is the busiest
// whole bucket; the current, unfinished one counts by its full width, which can only understate it.
func windowOf(b []int64, w, span, now, first int64) Window {
	var out Window
	var peak int64
	for _, v := range b {
		out.Bytes += v
		if v > peak {
			peak = v
		}
	}
	covered := span
	if d := now - first; d < covered {
		covered = d
	}
	if covered < 1000 {
		covered = 1000
	}
	out.Avg = float64(out.Bytes) / (float64(covered) / 1000)
	out.Peak = float64(peak) / (float64(w) / 1000)
	return out
}

// Keys lists the tracked keys, sorted.
func (h *History) Keys() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, 0, len(h.keys))
	for k := range h.keys {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
