package server

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"wayhop/internal/pbr"
)

// killswitchnames_stepWall moves a time's wall clock and leaves its monotonic reading, as NTP does.
func killswitchnames_stepWall(at time.Time, d time.Duration) time.Time {
	(*[2]uint64)(unsafe.Pointer(&at))[0] += uint64(d/time.Second) << 30
	return at
}

// An Apply takes a list's set away while a learn pass is renewing an address in it: the pass's load fails,
// and putting the old time back wrote into a map that was gone, which stopped the daemon mid-Apply.
func TestKillSwitchNames_SetDroppedDuringALearnPass(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.34")
	s := &Server{}
	s.ksn.loaded = true
	s.ksn.sets = map[string]map[netip.Addr]int64{"kn_x": {addr: s.ksn.clock() + 60}}
	plan := &pbr.Plan{GuardNameSets: []pbr.GuardNameSet{{Set: "kn_x"}}}
	s.holdNamePairs(context.Background(), plan, []ksNamePair{{"kn_x", addr}}, func(context.Context, string) error {
		s.ksn.mu.Lock()
		defer s.ksn.mu.Unlock()
		delete(s.ksn.sets, "kn_x")
		return errors.New("no such set")
	})
	if len(s.ksn.sets) != 0 {
		t.Errorf("the dropped set is back: %v", s.ksn.sets)
	}
}

// NTP setting a clock that started in the past expired every learned kill-switch address, in RAM and
// in the next file, while the kernel still held them.
func TestKillSwitchNames_SurviveAClockStep(t *testing.T) {
	var step time.Duration
	addr := netip.MustParseAddr("203.0.113.34")
	n := &ksNames{loaded: true, now: func() time.Time { return killswitchnames_stepWall(time.Now(), step) }}
	n.sets = map[string]map[netip.Addr]int64{"kn_x": {addr: n.clock() + ksNameTTL}}
	for _, step = range []time.Duration{48 * time.Hour, -48 * time.Hour} {
		if left := n.sets["kn_x"][addr] - n.clock(); left < ksNameTTL-5 || left > ksNameTTL {
			t.Errorf("after a clock step of %v the address has %d s left, want about %d", step, left, ksNameTTL)
		}
	}
}
