package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
)

const (
	tvMAC     = "02:00:00:00:00:01"
	laptopMAC = "de:ad:be:ef:00:11"
	bridgeMAC = "de:ad:be:ef:00:99"
)

func lease(mac, ip string) deviceInfo { return deviceInfo{MAC: mac, IP: ip} }

func TestDeviceMoves(t *testing.T) {
	const was, is = "10.77.0.10", "10.77.0.55"
	list := func(out, scope, group string) model.RoutingList {
		return model.RoutingList{ID: "l", Enabled: true, Outbound: out, Manual: []string{"192.0.2.0/24"}, ScopeMode: scope, ScopeGroups: []string{group}}
	}
	for _, tc := range []struct {
		name         string
		member       model.DeviceMember
		list         model.RoutingList
		leases, seen []deviceInfo
		want         string
	}{
		{"it has another lease", model.DeviceMember{MAC: tvMAC, IP: was}, list("awg", "only", "tv"), []deviceInfo{lease(tvMAC, is)}, nil, was + ">" + is},
		{"written in capitals", model.DeviceMember{MAC: strings.ToUpper("de:ad:be:ef:00:aa"), IP: was}, list("awg", "only", "tv"), []deviceInfo{lease("de:ad:be:ef:00:aa", is)}, nil, was + ">" + is},
		{"for everybody but it", model.DeviceMember{MAC: tvMAC, IP: was}, list("awg", "except", "tv"), nil, []deviceInfo{lease(tvMAC, is)}, was + ">" + is},
		{"still where it was too", model.DeviceMember{MAC: tvMAC, IP: was}, list("awg", "only", "tv"), []deviceInfo{lease(tvMAC, is)}, []deviceInfo{lease(tvMAC, was)}, ""},
		{"its old address has a new owner, the ARP entry stayed", model.DeviceMember{MAC: tvMAC, IP: was}, list("awg", "only", "tv"),
			[]deviceInfo{lease(tvMAC, is), lease(laptopMAC, was)}, []deviceInfo{lease(tvMAC, was)}, was + ">" + is},
		{"away, and its address was given to another", model.DeviceMember{MAC: tvMAC, IP: was}, list("awg", "only", "tv"), []deviceInfo{lease(laptopMAC, was)}, nil, was + ">"},
		{"behind a repeater that shows its own MAC", model.DeviceMember{MAC: tvMAC, IP: was}, list("awg", "only", "tv"), []deviceInfo{lease(tvMAC, was)}, []deviceInfo{lease(bridgeMAC, was)}, ""},
		{"the same without a lease table", model.DeviceMember{MAC: tvMAC, IP: was}, list("awg", "only", "tv"), nil, []deviceInfo{lease(bridgeMAC, was)}, ""},
		{"away", model.DeviceMember{MAC: tvMAC, IP: was}, list("awg", "only", "tv"), []deviceInfo{lease(laptopMAC, is)}, nil, ""},
		{"only an IPv6 address is seen", model.DeviceMember{MAC: tvMAC, IP: was}, list("awg", "only", "tv"), nil, []deviceInfo{lease(tvMAC, "fd00::5")}, ""},
		{"a network", model.DeviceMember{MAC: tvMAC, IP: "10.77.0.0/28"}, list("awg", "only", "tv"), []deviceInfo{lease(tvMAC, is)}, nil, ""},
		{"an address alone is what the user meant", model.DeviceMember{IP: was}, list("awg", "only", "tv"), []deviceInfo{lease(laptopMAC, was)}, nil, ""},
		{"by its MAC alone, and the kernel finds it so", model.DeviceMember{MAC: tvMAC}, list("awg", "only", "tv"), []deviceInfo{lease(tvMAC, is)}, nil, ""},
		{"by its MAC alone, and the core cannot", model.DeviceMember{MAC: tvMAC}, list("px", "only", "tv"), []deviceInfo{lease(tvMAC, is)}, nil, ">" + is},
		{"by its MAC alone, and away", model.DeviceMember{MAC: tvMAC}, list("px", "only", "tv"), nil, nil, ""},
		{"no list uses the group", model.DeviceMember{MAC: tvMAC, IP: was}, list("awg", "only", "other"), []deviceInfo{lease(tvMAC, is)}, nil, ""},
		{"the list is for everybody", model.DeviceMember{MAC: tvMAC, IP: was}, list("awg", "", "tv"), []deviceInfo{lease(tvMAC, is)}, nil, ""},
	} {
		prof := movedProfile()
		prof.DeviceGroups = []model.DeviceGroup{{ID: "tv", Name: "TV", Members: []model.DeviceMember{tc.member}}}
		prof.RoutingLists = []model.RoutingList{tc.list}
		var got []string
		for _, mv := range deviceMoves(&prof, "fast", tc.leases, tc.seen) {
			got = append(got, mv.old+">"+mv.now)
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// followRig is the feed harness with a list for the TV alone, applied, and a router that says who has
// which address.
type followRig struct {
	*feedHarness
	leases []deviceInfo
	hold   string
	built  int
}

func newFollowRig(t *testing.T) *followRig {
	t.Helper()
	r := &followRig{feedHarness: newFeedHarness(t, on(), "https://feed.example/a.txt")}
	leases, pairs := systemLANLeases, systemLANPairs
	systemLANLeases = func() []deviceInfo { return r.leases }
	systemLANPairs = func() []deviceInfo { return r.leases }
	t.Cleanup(func() { systemLANLeases, systemLANPairs = leases, pairs })
	if err := r.s.store.UpsertDeviceGroup(model.DeviceGroup{ID: "tv", Name: "TV", Members: []model.DeviceMember{{MAC: tvMAC, IP: "10.77.0.10"}, {IP: "10.77.0.200"}}}); err != nil {
		t.Fatal(err)
	}
	if err := r.s.store.UpsertRoutingList(model.RoutingList{ID: "tvonly", Name: "TV only", Enabled: true, Outbound: "direct",
		Manual: []string{"192.0.2.0/24"}, ScopeMode: "only", ScopeGroups: []string{"tv"}}); err != nil {
		t.Fatal(err)
	}
	c := r.s.committedRevision()
	r.s.recordApplied(true, &appliedRevision{Rev: "rev-tv", At: 2, Desired: &appliedDesired{Profile: r.s.store.Profile(), Config: r.s.config()}, Materialization: c.Materialization})
	r.s.follow.prepare = func(_ context.Context, base *appliedRevision, p model.Profile) (*feedSwap, string, error) {
		r.built++
		if r.hold != "" {
			return nil, r.hold, nil
		}
		next := base.Materialization
		next.Kernel.Nft = []byte(fmt.Sprintf("tv%d", r.built))
		return &feedSwap{prev: &base.Materialization, rev: &appliedRevision{Rev: fmt.Sprintf("rev-tv%d", r.built), Desired: &appliedDesired{Profile: p, Config: base.Desired.Config}, Materialization: next}}, "", nil
	}
	return r
}

func (r *followRig) look(n int) {
	for ; n > 0; n-- {
		r.s.deviceFollowPass(context.Background())
	}
}

// addresses is the TV's stored address in the saved profile and in the one in service.
func (r *followRig) addresses() string {
	p := r.s.store.Profile()
	return p.DeviceGroups[0].Members[0].IP + "/" + r.s.committedRevision().Desired.Profile.DeviceGroups[0].Members[0].IP
}

func TestAGroupsDeviceIsFollowedToItsNewAddress(t *testing.T) {
	r := newFollowRig(t)
	r.leases = []deviceInfo{lease(tvMAC, "10.77.0.10")}
	r.look(3)
	if got := r.addresses(); got != "10.77.0.10/10.77.0.10" || r.built != 0 {
		t.Fatalf("nothing moved, and got %s after %d builds", got, r.built)
	}
	// The user is in the middle of something else: that stays theirs.
	if err := r.s.store.UpsertRoutingList(model.RoutingList{ID: "work", Name: "Work", Enabled: true, Outbound: "direct", Manual: []string{"other.example"}}); err != nil {
		t.Fatal(err)
	}
	r.leases = []deviceInfo{lease(tvMAC, "10.77.0.55"), lease(laptopMAC, "10.77.0.10")}
	r.look(1)
	if got := r.addresses(); got != "10.77.0.10/10.77.0.10" {
		t.Fatalf("taken at the first look: %s", got)
	}
	r.look(1)
	if got := r.addresses(); got != "10.77.0.55/10.77.0.55" {
		t.Fatalf("the device moved, and the group says %s", got)
	}
	if got := strings.Join(r.swapLog(), " "); got != "tv1<-old" {
		t.Errorf("the kernel plane: %q", got)
	}
	in := r.s.committedRevision().Desired.Profile
	if in.RoutingListByID("work").Manual[0] != "work.example" || in.DeviceGroups[0].Members[1].IP != "10.77.0.200" {
		t.Errorf("more than the address went into service: %+v", in)
	}
	r.look(3)
	if r.built != 1 {
		t.Errorf("built %d times for one move", r.built)
	}
}

func TestAnAddressGivenToAnotherDeviceLeavesTheGroup(t *testing.T) {
	r := newFollowRig(t)
	r.leases = []deviceInfo{lease(laptopMAC, "10.77.0.10")} // the TV is off, the laptop got its address
	r.look(2)
	if got := r.addresses(); got != "/" {
		t.Fatalf("the laptop is still taken for the TV: %s", got)
	}
}

func TestADeviceIsNotFollowedAllDay(t *testing.T) {
	r := newFollowRig(t)
	for i := 1; i <= 6; i++ {
		r.leases = []deviceInfo{lease(tvMAC, fmt.Sprintf("10.77.0.%d", 100+i))}
		r.look(2)
	}
	if got := r.addresses(); got != "10.77.0.103/10.77.0.103" || r.built != deviceFollowADay {
		t.Errorf("after six moves in a day: %s, %d builds", got, r.built)
	}
	r.now = r.now.Add(25 * time.Hour)
	r.look(1)
	if got := r.addresses(); got != "10.77.0.106/10.77.0.106" {
		t.Errorf("the next day: %s", got)
	}
}

func TestAMoveThatNeedsTheCoreWaitsForReview(t *testing.T) {
	r := newFollowRig(t)
	r.hold = feedHoldCore
	r.leases = []deviceInfo{lease(tvMAC, "10.77.0.55")}
	r.look(6)
	if got := r.addresses(); got != "10.77.0.55/10.77.0.10" || r.built != 1 || len(r.swapLog()) != 0 {
		t.Errorf("%s, %d builds, swaps %v", got, r.built, r.swapLog())
	}
	// One look at a time, with nothing in the way: a Safe test, an Apply or switched-off routing is.
	busy := newFollowRig(t)
	busy.leases = r.leases
	busy.s.applyInProgress.Store(true)
	busy.look(3)
	if got := busy.addresses(); got != "10.77.0.10/10.77.0.10" {
		t.Errorf("while an Apply runs: %s", got)
	}
}

// The reconcile loop holds the Apply lock at the very second of every look: a look that gave up at once
// never got it, and the laptop stayed the TV until somebody applied something.
func TestAMoveMetByAnotherPassIsTriedAgain(t *testing.T) {
	r := newFollowRig(t)
	r.leases = []deviceInfo{lease(tvMAC, "10.77.0.55")}
	r.look(1)
	r.s.applyMu.Lock()
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	for range 4 {
		r.s.deviceFollowPass(gone) // held for longer than a look waits
	}
	if got := r.addresses(); got != "10.77.0.55/10.77.0.10" || r.built != 0 {
		t.Fatalf("while the lock is held: %s, %d builds", got, r.built)
	}
	time.AfterFunc(150*time.Millisecond, r.s.applyMu.Unlock)
	r.look(1)
	if got := r.addresses(); got != "10.77.0.55/10.77.0.55" {
		t.Errorf("a lock that comes free: %s", got)
	}
}

func TestAMoveThatCannotGoInLeavesTheOldRules(t *testing.T) {
	r := newFollowRig(t)
	r.kerr = fmt.Errorf("nft said no")
	r.leases = []deviceInfo{lease(tvMAC, "10.77.0.55")}
	r.look(4)
	if got := r.addresses(); got != "10.77.0.55/10.77.0.10" {
		t.Errorf("%s", got)
	}
	if got := strings.Join(r.swapLog(), " "); got != "tv1<-old old<-tv1" {
		t.Errorf("the kernel plane: %q", got)
	}
}
