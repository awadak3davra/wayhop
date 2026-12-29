package server

import (
	"context"
	"log"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"wayhop/internal/generator"
	"wayhop/internal/model"
)

// A device group stores a device's MAC address together with the address it had when it was picked.
// The kernel's rules match either of the two, the core the address alone. DHCP gives that address to
// another device sooner or later: a list for one device then applied to a second one too, and a device
// that came by the address of an excepted one went past a list with a kill switch. The router knows
// who has which address, so nobody has to type it: the stored address follows the device, or goes when
// another device was given it. Like a list update that applies itself, the change goes into service
// alone, as a swap of the kernel plane, and waits for Review where it would restart the core.

const (
	// deviceFollowEvery is how often the lease and the ARP table (both in RAM) are looked at. A change
	// is taken when two looks in a row say the same.
	deviceFollowEvery = time.Minute
	// deviceFollowADay bounds the flash writes a device can cause that keeps changing its address, as
	// with two DHCP servers in one network.
	deviceFollowADay = 3
)

// deviceMove is a group's device whose stored address is not its own any more. now is empty when the
// address belongs to another device and this one is not in the network: its MAC address remains.
type deviceMove struct {
	mac, old, now, name string
}

type deviceFollowBox struct {
	mu    sync.Mutex
	last  []deviceMove              // what the look before said
	took  map[string][]followedMove // MAC address -> where it was followed to, and when
	tried string                    // what cannot go into service by itself: not tried again as it is
	// prepare replaces prepareSwap in tests.
	prepare func(context.Context, *appliedRevision, model.Profile) (*feedSwap, string, error)
}

type followedMove struct {
	at time.Time
	to string
}

// systemLANLeases is the router's own DHCP leases; a variable so tests supply theirs. A lease names the
// MAC address the device itself sent, also behind a repeater that puts its own on the frames.
var systemLANLeases = func() []deviceInfo {
	b, err := os.ReadFile("/tmp/dhcp.leases")
	if err != nil {
		return nil
	}
	return dhcpDevices(string(b))
}

// deviceMoves finds, among the groups that enabled lists of prof use, the devices whose stored address
// is not theirs now. A device seen nowhere keeps its address unless a lease gave that to another one:
// the ARP table alone does not say so, a repeater shows its own MAC address there. A device stored by
// its MAC address only gets one where the core has to find it.
func deviceMoves(prof *model.Profile, mode string, leases, seen []deviceInfo) []deviceMove {
	owner := map[netip.Addr]string{}
	for _, d := range leases {
		if a, err := netip.ParseAddr(d.IP); err == nil {
			owner[a] = strings.ToLower(d.MAC)
		}
	}
	used, byCore := map[string]bool{}, map[string]bool{}
	for i := range prof.RoutingLists {
		rl := &prof.RoutingLists[i]
		if !rl.Enabled || rl.ScopeMode != "only" && rl.ScopeMode != "except" {
			continue
		}
		core := generator.ListDeviceByAddress(prof, rl, mode)
		for _, id := range rl.ScopeGroups {
			used[id] = true
			byCore[id] = byCore[id] || core
		}
	}
	var out []deviceMove
	for _, g := range prof.DeviceGroups {
		if !used[g.ID] {
			continue
		}
		for _, m := range g.Members {
			mac, ip := strings.ToLower(strings.TrimSpace(m.MAC)), strings.TrimSpace(m.IP)
			old, ok := memberPrefix(ip)
			if mac == "" || ip != "" && (!ok || !old.IsSingleIP() || !old.Addr().Is4()) || ip == "" && !byCore[g.ID] {
				continue
			}
			mv := deviceMove{mac: mac, old: ip, name: g.Name}
			var at []netip.Addr
			for _, d := range append(append([]deviceInfo(nil), leases...), seen...) {
				a, err := netip.ParseAddr(d.IP)
				if err != nil || !a.Is4() || a.IsLinkLocalUnicast() || !strings.EqualFold(d.MAC, mac) {
					continue
				}
				if d.Hostname != "" {
					mv.name = d.Hostname
				}
				if o := owner[a]; o == "" || o == mac { // an ARP entry outlives the address's change of hands
					at = append(at, a)
				}
			}
			switch {
			case ip != "" && slices.Contains(at, old.Addr()):
				continue
			case len(at) > 0:
				mv.now = at[0].String()
			case ip == "" || owner[old.Addr()] == "" || owner[old.Addr()] == mac:
				continue
			}
			if !slices.ContainsFunc(out, func(o deviceMove) bool { return o.mac == mv.mac && o.old == mv.old }) {
				out = append(out, mv)
			}
		}
	}
	return out
}

// deviceMoved is groups with moves put in, and whether that changed anything. The groups it changes
// are new ones: a profile's readers may still hold the old.
func deviceMoved(groups []model.DeviceGroup, moves []deviceMove) ([]model.DeviceGroup, bool) {
	out, changed := append([]model.DeviceGroup(nil), groups...), false
	for i := range out {
		members, hit := append([]model.DeviceMember(nil), out[i].Members...), false
		for j := range members {
			for _, mv := range moves {
				if strings.EqualFold(strings.TrimSpace(members[j].MAC), mv.mac) && strings.TrimSpace(members[j].IP) == mv.old {
					members[j].IP, hit = mv.now, true
					break
				}
			}
		}
		if hit {
			out[i].Members, changed = members, true
		}
	}
	return out, changed
}

func (s *Server) deviceFollowLoop(ctx context.Context) {
	t := time.NewTicker(deviceFollowEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.deviceFollowPass(ctx)
		}
	}
}

// deviceFollowPass is one look: what this one and the one before agree on goes into the saved profile,
// and into the one in service. While an Apply, a Safe test or a switched-off routing is in the way
// nothing is taken: the next look says the same.
func (s *Server) deviceFollowPass(ctx context.Context) {
	if s == nil || s.store == nil || s.config().Demo || s.feedBusy() != "" {
		return
	}
	saved := s.store.Profile()
	var base *model.Profile
	if c := s.committedRevision(); c != nil && c.Desired != nil {
		base = &c.Desired.Profile
	}
	if len(saved.DeviceGroups) == 0 && (base == nil || len(base.DeviceGroups) == 0) {
		return
	}
	leases, seen, mode := systemLANLeases(), systemLANPairs(), desiredRoutingMode(s.config())
	now := deviceMoves(&saved, mode, leases, seen)
	if base != nil {
		for _, mv := range deviceMoves(base, mode, leases, seen) {
			if !slices.Contains(now, mv) {
				now = append(now, mv)
			}
		}
	}
	b := &s.follow
	b.mu.Lock()
	defer b.mu.Unlock()
	var take []deviceMove
	for _, mv := range now {
		if slices.Contains(b.last, mv) && s.mayFollow(mv) {
			take = append(take, mv)
		}
	}
	b.last = now
	if len(take) == 0 {
		return
	}
	wrote, err := s.store.UpdateDeviceGroups(func(g []model.DeviceGroup) ([]model.DeviceGroup, bool) { return deviceMoved(g, take) })
	if err != nil {
		log.Printf("devices: the new address of a group's device could not be saved: %v", err)
		return
	}
	if wrote {
		log.Printf("devices: %s", deviceMovesText(take))
	}
	for _, mv := range take {
		if n := len(b.took[mv.mac]); n == 0 || b.took[mv.mac][n-1].to != mv.now {
			b.took[mv.mac] = append(b.took[mv.mac], followedMove{s.feedNow(), mv.now})
		}
	}
	if base == nil {
		return
	}
	if _, stale := deviceMoved(base.DeviceGroups, take); !stale {
		return
	}
	key := s.committedRevision().Rev + deviceMovesText(take)
	if key == b.tried {
		return
	}
	switch why, busy := s.deviceFollowApply(ctx, take); {
	case busy: // something else holds the planes for a moment: the next look tries again
	case why != "":
		b.tried = key
		log.Printf("devices: the new address waits for Review & Apply: %s", why)
	default:
		log.Print("devices: the lists for them follow")
	}
}

// mayFollow reports whether a device's address may be followed there: the bound a day, except for a
// move that is on its way into service already. Caller holds follow.mu.
func (s *Server) mayFollow(mv deviceMove) bool {
	b := &s.follow
	if b.took == nil {
		b.took = map[string][]followedMove{}
	}
	day := s.feedNow().Add(-24 * time.Hour)
	took := slices.DeleteFunc(b.took[mv.mac], func(f followedMove) bool { return f.at.Before(day) })
	b.took[mv.mac] = took
	return len(took) < deviceFollowADay || took[len(took)-1].to == mv.now
}

func deviceMovesText(moves []deviceMove) string {
	var out []string
	for _, mv := range moves {
		switch {
		case mv.now == "":
			out = append(out, mv.name+" is known by its MAC address alone now, "+mv.old+" belongs to another device")
		case mv.old == "":
			out = append(out, mv.name+" has the address "+mv.now)
		default:
			out = append(out, mv.name+" has the address "+mv.now+" now, not "+mv.old)
		}
	}
	return strings.Join(out, "; ")
}

// deviceFollowApply puts moves into the configuration in service, and nothing else: the way a list
// update applies itself (feedApplyJudged). It returns why they wait for Review instead, "" when they
// are in; busy when something else is at work on the planes just now.
func (s *Server) deviceFollowApply(ctx context.Context, moves []deviceMove) (why string, busy bool) {
	// Waited for: the reconcile loop's ticks and these fall on the same second, so at every look the
	// lock is its.
	if !s.lockApply(ctx) {
		return feedHoldApply, true
	}
	defer s.applyMu.Unlock()
	if why := s.feedBusy(); why != "" {
		return why, true
	}
	if s.liveRollbackFailed() != nil {
		return feedHoldRollback, true
	}
	base := s.committedRevision()
	if base == nil || base.Desired == nil || !base.Materialization.known() {
		return feedHoldNotApplied, false
	}
	s.applyInProgress.Store(true)
	s.setStage("list_update")
	defer func() {
		s.applyInProgress.Store(false)
		s.setStage("")
	}()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyDetachedTimeout)
	defer cancel()
	profile := base.Desired.Profile
	profile.DeviceGroups, _ = deviceMoved(profile.DeviceGroups, moves)
	prepare := s.prepareSwap
	if s.follow.prepare != nil {
		prepare = s.follow.prepare
	}
	swap, hold, err := prepare(ctx, base, profile)
	switch {
	case err != nil:
		return "the change could not be prepared: " + err.Error(), false
	case hold != "":
		return hold, false
	case swap == nil:
		return "", false
	}
	ops, next := s.productionExecOps(), &swap.rev.Materialization
	s.setInFlight(true, swap.rev.Rev) // a crash from here converges to the committed (previous) state
	if err := s.feedSwapPlanes(ctx, ops, swap.prev, next); err != nil {
		_ = s.feedSwapBack(ctx, ops, next, swap.prev)
		s.clearInFlight()
		return "the new rules could not be installed, the previous ones stay: " + err.Error(), false
	}
	s.flushStaleFlows(swap.prev.kernelPlan(), next.kernelPlan())
	s.commitSwap(swap)
	return "", false
}
