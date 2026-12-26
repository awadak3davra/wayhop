package rtblackhole

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"
)

type logTable struct{ ops []string }

func (l *logTable) List() ([]netip.Prefix, error) { return nil, nil }
func (l *logTable) Add(p netip.Prefix) error      { l.ops = append(l.ops, "+"); return nil }
func (l *logTable) Del(p netip.Prefix) error      { l.ops = append(l.ops, "-"); return nil }
func (l *logTable) DelThrow(netip.Prefix) error   { return nil }
func (l *logTable) Close() error                  { return nil }

// While a core runs no more than Burst changes go out without a pause, additions and removals counted
// together; without one nothing waits; every change is made either way.
func TestPacedPausesBetweenBursts(t *testing.T) {
	defer func() { pause = time.Sleep }()
	for _, core := range []bool{true, false} {
		l := &logTable{}
		var at []int
		pause = func(d time.Duration) {
			if d != BurstGap {
				t.Fatalf("paused %s", d)
			}
			at = append(at, len(l.ops))
		}
		p := Paced(l, func() bool { return core })
		for i := range 2*Burst + 7 {
			pfx := netip.MustParsePrefix(fmt.Sprintf("198.51.100.%d/32", i))
			if i%2 == 0 {
				_ = p.Add(pfx)
			} else {
				_ = p.Del(pfx)
			}
		}
		var want []int
		if core {
			want = []int{Burst, 2 * Burst}
		}
		if len(l.ops) != 2*Burst+7 || !slices.Equal(at, want) {
			t.Fatalf("core %v: %d changes, pauses after %v, want %v", core, len(l.ops), at, want)
		}
	}
}
