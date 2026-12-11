package underlay

import (
	"sync"
	"time"
)

// DedupWindow is how long an identical event is kept from the bot after it was sent once.
const DedupWindow = 10 * time.Minute

// Dedup tells repeats apart: an event with the same tunnel, kind, from and to as one sent less than
// Window ago is a repeat. The log keeps every event; only the alert is held back (health.Event.Quiet).
type Dedup struct {
	Window time.Duration
	mu     sync.Mutex
	last   map[string]time.Time
}

// Repeat records e for tunnel and reports whether it repeats one inside the window.
func (d *Dedup) Repeat(tunnel string, e Event) bool {
	w := d.Window
	if w <= 0 {
		w = DedupWindow
	}
	key := tunnel + "\x00" + e.Kind + "\x00" + e.From + "\x00" + e.To
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.last == nil {
		d.last = map[string]time.Time{}
	}
	for k, at := range d.last { // bounded: forget what left the window
		if e.At.Sub(at) >= w {
			delete(d.last, k)
		}
	}
	if at, ok := d.last[key]; ok && e.At.Sub(at) < w {
		return true
	}
	d.last[key] = e.At
	return false
}
