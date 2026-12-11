package failover

import (
	"hash/fnv"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// coreorder.go drives the "in order" groups (model.GroupFallback) that the PROXY CORE carries. sing-box
// has no strict-order outbound: a fallback group used to be emitted as `urltest`, which keeps the
// fastest member within a tolerance and never returns to the first one. The generator now emits such a
// group as a `selector` (members in order, the first as default), and this elector moves it through
// the Clash API, with the same decision code as the kernel plane's elector (Runner: ideal/Decide with
// PolicyOrdered, min-dwell, the failback hold, flap damping):
//
//   - the first member that works carries the group;
//   - an incumbent is dead only after Cfg.FailCycles consecutive probes without a success (the kernel
//     path's fall hysteresis, counted on the health monitor's probes of that member);
//   - an earlier member that works again takes the group back once it has stayed wanted for the
//     failback hold (the group's failback time, default 5 min);
//   - the committed member is remembered (a RAM file, through SetMemory), so a daemon restart keeps it
//     instead of snapping back to the first member; a core restart that brings the selector up on its
//     default is put back on the next tick (a restore, not a switch).
//
// Pure apart from the two interfaces handed in: no Clash, no files.

// MemberProbe is what the elector needs to know about one member from the health monitor.
type MemberProbe struct {
	ID string
	// Known: the monitor has a committed verdict (alive or down) for it. A member nobody has probed yet
	// is neither, and a group is not decided on such guesses right after a start.
	Known bool
	// Alive is the monitor's committed state (its own fast-out/slow-in hysteresis applied).
	Alive     bool
	LatencyMs int
	// ConsecFail is the member's run of consecutive probes without a success, raw (before the
	// monitor's own hysteresis). The incumbent's fall hysteresis counts these.
	ConsecFail int
}

// CoreHealth is the health monitor as the elector reads it (health.Monitor.MemberProbes).
type CoreHealth interface {
	MemberProbes(ids []string) []MemberProbe
}

// CoreSelector is the live core: the member a selector group routes through now, and the switch.
type CoreSelector interface {
	// Now is the group's live selection; ok=false when the core could not be read for it.
	Now(group string) (member string, ok bool)
	Select(group, member string) error
}

// CoreGroup is one in-order group the core carries as a selector.
type CoreGroup struct {
	ID      string
	Name    string
	Members []string // in the operator's order: the ones the core's selector holds
	Cfg     Config   // FailCycles and FailbackHoldMS from the group's test settings
}

// CoreEvent is one change the elector made to a selector.
type CoreEvent struct {
	Group, Name string
	From, To    string
	At          int64
	Reason      string // ReasonElected | ReasonDead | ReasonRecovered
	Detail      string // the decision's own words
	Emergency   bool
	// Restore: the core's selection was not the elector's (a core restart came up on its default, or
	// someone picked a member by hand) and the elector put its member back. Not a failover.
	Restore bool
}

// coreStartupGraceMS bounds how long a group waits for every member to have a verdict: after that a
// member still unknown counts as not working, so one exit the monitor cannot probe does not freeze the
// group forever.
const coreStartupGraceMS = 2 * 60 * 1000

// CoreElector keeps, per group, the committed member, the Runner's timers and the fall streak. Tick
// from one goroutine; Owned and Committed may be called concurrently.
type CoreElector struct {
	mu        sync.Mutex
	runners   map[string]*Runner
	committed map[string]string
	keys      map[string]string // group -> memoryKey its committed member and timers belong to
	firstSeen map[string]int64
	// memory is, per group and member list (memoryKey), the member last committed. It outlives the
	// process through memSave (RAM only, like the kernel elector's).
	memory   map[string]string
	memSave  func(map[string]string)
	memDirty bool

	omu   sync.Mutex
	owned []string // the groups handed to the last Tick, for the API
}

// NewCoreElector returns an elector that has chosen nothing yet.
func NewCoreElector() *CoreElector {
	return &CoreElector{runners: map[string]*Runner{}, committed: map[string]string{}, keys: map[string]string{},
		firstSeen: map[string]int64{}, memory: map[string]string{}}
}

// SetMemory seeds the remembered members (read back after a restart) and sets save, called with a copy
// of the whole memory at the end of a Tick that changed it. save may be nil.
func (e *CoreElector) SetMemory(seed map[string]string, save func(map[string]string)) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, v := range seed {
		if k != "" && v != "" {
			e.memory[k] = v
		}
	}
	e.memSave = save
}

// Owned is the groups the last Tick drove, sorted.
func (e *CoreElector) Owned() []string {
	if e == nil {
		return nil
	}
	e.omu.Lock()
	defer e.omu.Unlock()
	return append([]string(nil), e.owned...)
}

// Committed is the member the elector last chose for group, "" if none.
func (e *CoreElector) Committed(group string) string {
	if e == nil {
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.committed[group]
}

// memoryKey ties a remembered member to the group's member list: an Apply that reorders the members
// (or adds one) is the operator restating the order, and the remembered member of the old list must not
// hold the new first member off for a failback hold.
func memoryKey(g CoreGroup) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.Join(g.Members, "\n")))
	return g.ID + "#" + strconv.FormatUint(uint64(h.Sum32()), 16)
}

func isMember(g CoreGroup, id string) bool {
	if id == "" {
		return false
	}
	for _, m := range g.Members {
		if m == id {
			return true
		}
	}
	return false
}

// coreHealth is the health the Runner decides over: the monitor's committed verdict for every member
// except the incumbent, which is alive until FailCycles consecutive probes failed (the kernel path's
// fall hysteresis; the monitor alone would drop it after two). ready=false while some member has no
// verdict yet, inside the startup grace.
func coreHealth(g CoreGroup, probes []MemberProbe, incumbent string, firstSeen, now int64) (out []MemberHealth, ready bool) {
	by := make(map[string]MemberProbe, len(probes))
	for _, p := range probes {
		by[p.ID] = p
	}
	ready = true
	out = make([]MemberHealth, 0, len(g.Members))
	for _, id := range g.Members {
		p := by[id]
		if !p.Known && now-firstSeen < coreStartupGraceMS {
			ready = false
		}
		alive := p.Known && p.Alive
		if id == incumbent && p.Known {
			alive = p.ConsecFail < g.Cfg.failCycles()
		}
		out = append(out, MemberHealth{ID: id, Alive: alive, LatencyMs: p.LatencyMs})
	}
	return out, ready
}

// Tick decides every group once and moves the selectors that should move. Groups absent from groups
// are forgotten (their memory is kept: a group the core briefly did not report finds it again).
func (e *CoreElector) Tick(groups []CoreGroup, hs CoreHealth, sel CoreSelector, now int64) []CoreEvent {
	if e == nil || hs == nil || sel == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	live := map[string]bool{}
	var out []CoreEvent
	for _, g := range groups {
		if len(g.Members) == 0 {
			continue
		}
		live[g.ID] = true
		if _, ok := e.firstSeen[g.ID]; !ok {
			e.firstSeen[g.ID] = now
		}
		cur, ok := sel.Now(g.ID)
		if !ok {
			continue
		}
		key := memoryKey(g)
		if e.keys[g.ID] != key {
			// A new member list (an Apply that reordered, added or removed members): the operator
			// restated the order, so the old list's choice and its pending hold do not carry over.
			delete(e.committed, g.ID)
			delete(e.runners, g.ID)
			e.keys[g.ID] = key
		}
		probes := hs.MemberProbes(g.Members)
		// The incumbent is the member this elector committed. Without one (first sight after a start,
		// or an Apply that changed the members): the member it remembers committing, when that still
		// works; else what the core holds, when the order would keep it anyway; else nothing, and the
		// order's choice commits now.
		incumbent := e.committed[g.ID]
		if !isMember(g, incumbent) {
			incumbent = ""
		}
		adopted := false
		if incumbent == "" {
			for _, cand := range []string{e.memory[key], cur} {
				if !isMember(g, cand) {
					continue
				}
				h, ready := coreHealth(g, probes, cand, e.firstSeen[g.ID], now)
				if !ready {
					break
				}
				alive := false
				for _, m := range h {
					if m.ID == cand {
						alive = m.Alive
					}
				}
				if !alive {
					continue
				}
				if cand == cur && cand != e.memory[key] {
					if want, _ := ideal(DecideInput{Policy: PolicyOrdered, Members: h, Current: cand, Now: now}); want != cand {
						continue
					}
				}
				incumbent, adopted = cand, true
				break
			}
		}
		health, ready := coreHealth(g, probes, incumbent, e.firstSeen[g.ID], now)
		if !ready {
			continue // a start: wait for the monitor's first verdicts rather than move on guesses
		}
		if adopted {
			e.committed[g.ID] = incumbent
			e.rememberLocked(key, incumbent)
		}
		r := e.runners[g.ID]
		if r == nil {
			r = NewRunner()
			e.runners[g.ID] = r
		}
		cs := &coreSelect{sel: sel, group: g.ID, live: cur, incumbent: incumbent}
		spec := GroupSpec{ID: g.ID, Policy: PolicyOrdered, Members: g.Members, Cfg: g.Cfg}
		switched := false
		for _, sw := range r.Tick([]GroupSpec{spec}, staticHealth(health), cs, now) {
			switched = true
			reason := ReasonRecovered
			switch {
			case sw.From == "":
				reason = ReasonElected
			case sw.Emergency:
				reason = ReasonDead
			}
			e.committed[g.ID] = sw.To
			e.rememberLocked(key, sw.To)
			if sw.To == cur {
				continue // the core already routed through it: adopted, nothing moved
			}
			out = append(out, CoreEvent{Group: g.ID, Name: g.Name, From: cur, To: sw.To, At: now,
				Reason: reason, Detail: sw.Reason, Emergency: sw.Emergency})
		}
		// No switch, but the core is not on the elector's member: put it back.
		if !switched && incumbent != "" && incumbent != cur {
			if err := sel.Select(g.ID, incumbent); err == nil {
				out = append(out, CoreEvent{Group: g.ID, Name: g.Name, From: cur, To: incumbent, At: now,
					Reason: ReasonElected, Detail: "restored the elected member", Restore: true})
			}
		}
	}
	for id := range e.committed {
		if !live[id] {
			delete(e.committed, id)
		}
	}
	for id := range e.runners {
		if !live[id] {
			delete(e.runners, id)
		}
	}
	for id := range e.firstSeen {
		if !live[id] {
			delete(e.firstSeen, id)
		}
	}
	for id := range e.keys {
		if !live[id] {
			delete(e.keys, id)
		}
	}
	// A group whose member list changed leaves its old key behind: drop the keys of groups handed in
	// under another list. Keys of groups not handed in at all are kept.
	for k := range e.memory {
		id := k
		if i := strings.LastIndexByte(k, '#'); i >= 0 {
			id = k[:i]
		}
		if !live[id] {
			continue
		}
		stale := true
		for _, g := range groups {
			if g.ID == id && memoryKey(g) == k {
				stale = false
			}
		}
		if stale {
			delete(e.memory, k)
			e.memDirty = true
		}
	}
	e.flushMemoryLocked()
	owned := make([]string, 0, len(live))
	for id := range live {
		owned = append(owned, id)
	}
	sort.Strings(owned)
	e.omu.Lock()
	e.owned = owned
	e.omu.Unlock()
	return out
}

func (e *CoreElector) rememberLocked(key, member string) {
	if member == "" || e.memory[key] == member {
		return
	}
	e.memory[key] = member
	e.memDirty = true
}

func (e *CoreElector) flushMemoryLocked() {
	if !e.memDirty || e.memSave == nil {
		return
	}
	e.memDirty = false
	cp := make(map[string]string, len(e.memory))
	for k, v := range e.memory {
		cp[k] = v
	}
	e.memSave(cp)
}

// coreSelect is the Runner's Selector over one core group. Selections reports the elector's incumbent
// (not the core's live pick, which after a core restart is only the default), Select moves the core
// when it is elsewhere, and Interrupt does nothing: the generated selector carries the group's
// "drop old connections after a switch" setting (interrupt_exist_connections), and sing-box applies
// it on every selection change, emergency or not, exactly as the urltest outbound did before.
type coreSelect struct {
	sel       CoreSelector
	group     string
	live      string
	incumbent string
}

func (c *coreSelect) Selections() map[string]string { return map[string]string{c.group: c.incumbent} }

func (c *coreSelect) Select(_ string, member string) error {
	if member == c.live {
		return nil
	}
	if err := c.sel.Select(c.group, member); err != nil {
		return err
	}
	c.live = member
	return nil
}

func (c *coreSelect) Interrupt(string) error { return nil }
