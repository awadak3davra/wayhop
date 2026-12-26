package rtblackhole

import (
	"net/netip"
	"time"
)

// Burst and BurstGap are how fast route changes may come while a sing-box core runs. The core follows
// the routes of every table over netlink, and its socket holds one or two hundred changes (170 messages
// filled it on a KeeneticOS router, about 350 in a test). sing-box 1.13 does not survive losing one:
// it spins on a full CPU core until it is restarted (watchdog/wedge.go), and one unbroken batch of 400
// changes was enough. A burst is well under what the socket holds, and the gap is for the core to read it.
const (
	Burst    = 50
	BurstGap = 10 * time.Millisecond
)

// pause waits between two bursts (a variable for tests).
var pause = time.Sleep

// Paced is t with its changes spread out: before each burst after the first it asks on, and waits
// BurstGap when that says a core runs. Nothing is reordered or left out.
func Paced(t Table, on func() bool) Table {
	return &pacedTable{Table: t, on: on}
}

type pacedTable struct {
	Table
	on func() bool
	n  int
}

func (t *pacedTable) step() {
	if t.n > 0 && t.n%Burst == 0 && t.on() {
		pause(BurstGap)
	}
	t.n++
}

func (t *pacedTable) Add(p netip.Prefix) error { t.step(); return t.Table.Add(p) }
func (t *pacedTable) Del(p netip.Prefix) error { t.step(); return t.Table.Del(p) }
