package health

import (
	"sort"
	"time"

	"wayhop/internal/model"
)

// spare.go: which exits one tick asks, and how soon the next tick comes.
//
// A check of a proxy is a handshake with its server and another with the test address, 7 to 10 KB
// both ways. Every exit was asked on every tick, so a subscription of 75 working servers cost about
// 460 handshakes a minute and gigabytes a day with nobody using the router. Only the exits traffic
// may be leaving by need an answer every tick; the rest wait in reserve and take turns.

const (
	// spareEvery is how long the answer of an exit in reserve stands, sparePerTick how many of them one
	// tick asks. Up to ten in reserve are each asked every 50 seconds, more take turns: 75 are gone
	// round in about six minutes. The moment the exit in use stops answering all of them are asked at
	// once (pickProbes), so a switch is not decided on old answers.
	spareEvery   = 50 * time.Second
	sparePerTick = 2
	// newPerTick is how many exits without an answer one tick takes. A new subscription of 75 mostly dead servers in one tick made it last
	// most of a minute, with nothing recorded and the group on a dead one until it ended.
	newPerTick = probeConcurrency
	// recheckAfter replaces the tick interval while an exit in use has failed a check and is not given
	// up on yet: the group leaves it after three failures in a row, and they need not take 30 seconds.
	recheckAfter = 5 * time.Second
)

// usedExits names the endpoints and groups traffic may be leaving by now: what the rules, the lists
// and the resolvers point at, and the member every group is on (now, from the core). The value says
// whether a failed check of it may be repeated early: not where the group has its own number of failed
// checks before switching, which the operator set in ordinary checks.
func usedExits(p *model.Profile, now map[string]string) map[string]bool {
	used := map[string]bool{}
	var add func(id string)
	add = func(id string) {
		if id == "" || used[id] {
			return
		}
		used[id] = true
		add(now[id])
	}
	for _, g := range p.Groups {
		add(g.ID)
	}
	for _, r := range p.Rules {
		add(r.Outbound)
	}
	for _, l := range p.RoutingLists {
		if !l.Enabled {
			continue
		}
		add(l.Outbound)
		add(l.DownloadVia)
		for _, c := range l.Candidates {
			add(c)
		}
	}
	if p.DNS != nil {
		for _, s := range p.DNS.Servers {
			add(s.Detour)
		}
	}
	for _, g := range p.Groups {
		if m := now[g.ID]; m != "" && g.Test != nil && g.Test.FailCycles > 0 {
			used[m] = false
		}
	}
	return used
}

// panelInterval is the check interval the panel's dialogs write into every group they make, whether or
// not anybody looked at it. It is not a choice, and 75 servers asked every minute are a gigabyte a day.
const panelInterval = 60 * time.Second

// memberChecks is what the groups say about checking their members: the address of the first group
// that sets one, and the shortest interval a group sets (0 = none does).
func memberChecks(groups []model.Group) (urls map[string]string, every map[string]time.Duration) {
	urls, every = map[string]string{}, map[string]time.Duration{}
	for _, g := range groups {
		if g.Test == nil {
			continue
		}
		iv := time.Duration(g.Test.Interval) * time.Second
		for _, id := range g.Members {
			if g.Test.URL != "" && urls[id] == "" {
				urls[id] = g.Test.URL
			}
			if iv > 0 && iv != panelInterval && (every[id] == 0 || iv < every[id]) {
				every[id] = iv
			}
		}
	}
	return urls, every
}

// pickProbes returns the endpoints one tick asks (groups are never asked):
//
//   - every exit in use, every tunnel of the router (a ping), and every exit whose state is in doubt;
//   - of those with no answer recorded yet, newPerTick, spread over the list (a subscription is sorted by
//     country, and the first twenty are often one dead place), each asked once before any is asked again:
//     while none of them answers the local-fault gate records nothing, and the same share was picked
//     for ever;
//   - of the cold ones, coldPerTick in rotation: coldAfter failed checks in a row, or a single one for
//     an exit that has never answered and carries nothing. Seventy dead servers of a new subscription
//     made every tick last most of a minute until each had failed three times;
//   - of the ones in reserve, those whose last answer is spareEvery old, sparePerTick at a time, the
//     oldest answer first. A group's own check interval replaces both numbers for its members.
//
// All those in reserve are asked at once on the tick after an exit in use failed its first check, and
// while no exit answers at all. While that exit is being asked again (recheck) nobody is asked who
// would only make the tick longer: the cold ones and those with no answer yet.
func (m *Monitor) pickProbes(tgs []target, used map[string]bool, now int64) []target {
	m.mu.Lock()
	defer m.mu.Unlock()
	alarm := m.localFault
	for id := range used {
		alarm = alarm || m.probeFails[id] == 1
	}
	last := func(id string) int64 {
		if s := m.stats[id]; s != nil {
			return s.lastProbe
		}
		return 0
	}
	out := make([]target, 0, len(tgs))
	var never, fresh, cold, spare []target
	m.leftOut, m.moreNew = false, false
	if m.newAsked == nil {
		m.newAsked = map[string]int64{}
	}
	for _, tg := range tgs {
		_, inUse := used[tg.id]
		s := m.stats[tg.id]
		switch {
		case tg.kind != "endpoint":
		case m.probeFails[tg.id] >= coldAfter, !inUse && m.probeFails[tg.id] > 0 && s != nil && s.ok == 0:
			cold = append(cold, tg)
		// No answer either way so far. One saved and not applied yet has been asked many times: the core
		// does not know it, which says nothing about it.
		case (s == nil || s.ok+s.fail == 0) && m.newAsked[tg.id] == 0:
			never = append(never, tg)
		case s == nil || s.ok+s.fail == 0:
			fresh = append(fresh, tg)
		case inUse || alarm || tg.iface != "" || s.state != Alive || s.consecFail > 0 || m.spareEvery <= 0:
			out = append(out, tg)
		case tg.every > 0:
			if now-s.lastProbe >= (tg.every - m.interval/2).Milliseconds() {
				out = append(out, tg)
			} else {
				m.leftOut = true
			}
		case now-s.lastProbe >= m.spareEvery.Milliseconds() || now < s.lastProbe:
			spare = append(spare, tg)
		default:
			m.leftOut = true
		}
	}
	if m.recheck {
		m.leftOut = m.leftOut || len(never) > 0
		never, fresh, cold = nil, nil, nil
	}
	share := never
	if n := len(never); n > m.newPerTick {
		m.leftOut, m.moreNew, share = true, true, nil
		for i := 0; i < m.newPerTick; i++ {
			share = append(share, never[i*n/m.newPerTick])
		}
	} else if room := m.newPerTick - n; len(fresh) > room {
		sort.SliceStable(fresh, func(i, j int) bool { return m.newAsked[fresh[i].id] < m.newAsked[fresh[j].id] })
		share = append(share, fresh[:room]...)
	} else {
		share = append(share, fresh...)
	}
	m.round++
	for _, tg := range share {
		m.newAsked[tg.id] = m.round
	}
	out = append(out, share...)
	if len(spare) > sparePerTick {
		m.leftOut = true
		sort.SliceStable(spare, func(i, j int) bool { return last(spare[i].id) < last(spare[j].id) })
		spare = spare[:sparePerTick]
	}
	out = append(out, spare...)
	if len(cold) <= coldPerTick {
		return append(out, cold...)
	}
	start := m.coldCursor % len(cold)
	for i := 0; i < coldPerTick; i++ {
		out = append(out, cold[(start+i)%len(cold)])
	}
	m.coldCursor = (start + coldPerTick) % len(cold)
	return out
}

// failingInUse reports whether an exit in use that the core carries has just started to fail its
// checks, so the next tick should not wait for its turn. Nor should it when nobody of those asked
// answered and some were left out: only asking them says whether it is the exit or the line.
func (m *Monitor) failingInUse(tgs []target, used map[string]bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.localFault && !m.leftOut {
		return false
	}
	for _, tg := range tgs {
		if !used[tg.id] || tg.iface != "" {
			continue
		}
		if s, n := m.stats[tg.id], m.probeFails[tg.id]; m.localFault && s != nil && s.state == Alive || !m.localFault && n > 0 && n < coldAfter {
			return true
		}
	}
	return false
}

// noneWorks reports that no exit is known to work: a first start, a new subscription, an outage.
func (m *Monitor) noneWorks(tgs []target) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, tg := range tgs {
		if s := m.stats[tg.id]; tg.kind == "endpoint" && s != nil && s.state == Alive {
			return false
		}
	}
	return true
}

// tellFirst records an exit that answered while none was known to work and has the groups decided at
// once. The rest of its tick may be seconds of timeouts, with every site waiting for them.
func (m *Monitor) tellFirst(tg target, latency int, now int64) {
	m.record(tg.id, tg.name, tg.kind, Alive, latency, now)
	m.mu.Lock()
	fn := m.roundDone
	m.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// CheckNow starts the next tick at once: an Apply has just put new connections into service. What was
// asked before it says nothing of them, the core did not know them: they are new again, so the first
// silent share of a subscription is not taken for the line (leftOut) and the next share follows at once.
func (m *Monitor) CheckNow() {
	m.mu.Lock()
	m.newAsked = nil
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// SetRoundDone names what runs after every tick, once its answers are recorded, and when the first
// exit that works is found: the core's groups are decided then, not up to a tick later. fn must not
// block, and two checks may call it at once.
func (m *Monitor) SetRoundDone(fn func()) {
	m.mu.Lock()
	m.roundDone = fn
	m.mu.Unlock()
}

// afterRound runs the SetRoundDone hook and returns how long after its start the next tick is due.
func (m *Monitor) afterRound() time.Duration {
	m.mu.Lock()
	fn, wait := m.roundDone, m.interval
	if m.recheck && recheckAfter < wait {
		wait = recheckAfter
	}
	if m.moreNew {
		wait = 0 // some were never asked: go on with them
	}
	m.mu.Unlock()
	if fn != nil {
		fn()
	}
	return wait
}

// steadyLatency is the middle one of the last three measured delays (the larger of two): one slow
// answer of the exit in use, or one lucky answer of another, is not a reason to move a group.
func (s *stat) steadyLatency() int {
	var got []int
	for i := 1; i <= s.recentN && len(got) < 3; i++ {
		if p := s.recent[(s.recentPos-i+healthWindow)%healthWindow]; p.ok {
			got = append(got, p.latency)
		}
	}
	if len(got) == 0 {
		return s.lastLatency
	}
	sort.Ints(got)
	return got[len(got)/2]
}
