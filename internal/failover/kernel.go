package failover

import (
	"fmt"
	"slices"
	"sort"
	"sync"
)

// kernel.go runs the decision brain against the KERNEL routing plane instead of a proxy core.
//
// On the kernel plane a failover group is not a device. A routing list's packets are marked, an
// `ip rule` sends the mark to a table, and the table holds one `default dev <iface>`. Electing a
// member is re-pointing that one route. Nothing here touches the router: the caller reads the tables,
// runs the probes and hands both in, and TableRoutes is the one write this file asks for.
//
// The runtime unit is a TABLE with its candidate set and its probe targets (TableUnit), not a group.
// A group whose routing lists share one table is one producer of units; a routing list with its own
// table and its own targets (the list's destinations) is another, and plugs in here unchanged.

// UnitKey names one unit: the owner that produced it ("group:<id>", later "list:<id>") and the
// routing table it elects into.
type UnitKey struct {
	Owner string
	Table int
}

func (k UnitKey) String() string { return fmt.Sprintf("%s@%d", k.Owner, k.Table) }

// TableUnit is one table to elect for.
type TableUnit struct {
	Key        UnitKey
	Name       string // display name, for logs and the API
	Group      string // the group the unit came from, "" when its producer is not a group
	Policy     Policy
	Candidates []string                    // in the operator's order
	Iface      map[string]string           // candidate → kernel link; one without a link is never elected
	Throughput map[string]ThroughputSample // candidate → last successful throughput sample
	// Targets are what a candidate is judged against for THIS unit ("host:port", resolved by the
	// caller): the destinations probed through the candidate's link. The producer decides them — a
	// group's test URL today, a list's own destinations later. A candidate that reaches its own
	// health target but none of these is not a working exit for this table.
	Targets []string
	// Backup are asked through a candidate only when none of Targets answered through it (BackupKeys),
	// and it is alive when one of them does: a check address that is down, or that one exit cannot
	// reach, is not a dead tunnel.
	Backup []string
	Pick   string // selector only: the operator's pick (see DecideInput.Pick)
	Cfg    Config
	// LinkDown names the candidates whose kernel link is known to be down (missing or not UP). Such a
	// candidate is dead at once; an incumbent dead for another reason gets the fall hysteresis
	// (Cfg.FailCycles). nil = no link state known.
	LinkDown map[string]bool
	// NoData names the candidates that answer a handshake and carry no data (the caller downloaded
	// through them). Each is dead at once, as with LinkDown, while another candidate works.
	NoData map[string]bool
	// List makes this a routing list's own unit ("fastest" mode): pin, exclusions, what to do when
	// every candidate is down, and decisions only on the list's own measurement cycle. nil = a
	// group's unit, decided every tick exactly as before.
	List *ListPolicy
}

// Accepts reports whether iface is a legitimate value for this unit's table: the link of one of its
// candidates. This is the kernel-plane verification rule for an elected table — the plan fixes the
// TABLE and the candidate SET, never the member, so any candidate is correct and anything else is not.
func (u TableUnit) Accepts(iface string) bool { return u.CandidateFor(iface) != "" }

// CandidateFor is the candidate whose link is iface, "" if none.
func (u TableUnit) CandidateFor(iface string) string {
	if iface == "" {
		return ""
	}
	for _, c := range u.Candidates {
		if u.Iface[c] == iface {
			return c
		}
	}
	return ""
}

// ProbeKey is one measurement subject: Target through link Iface. Units that share a target and a
// link share the measurement within a cycle.
type ProbeKey struct {
	Iface  string
	Target string
}

// ProbeResult is what one cycle measured for a ProbeKey. Ran is false when nothing was measured (the
// probe could not be started); the election then falls back to the endpoint's monitored state rather
// than calling the candidate dead.
type ProbeResult struct {
	Ran       bool
	Attempts  int
	Successes int
	MedianMs  int // median handshake time over the successful attempts
}

// ProbeKeys lists the measurements units need, each once, in a stable order.
func ProbeKeys(units []TableUnit) []ProbeKey {
	seen := map[ProbeKey]bool{}
	var out []ProbeKey
	for _, u := range units {
		for _, c := range u.Candidates {
			iface := u.Iface[c]
			if iface == "" {
				continue
			}
			for _, t := range u.Targets {
				k := ProbeKey{Iface: iface, Target: t}
				if !seen[k] {
					seen[k] = true
					out = append(out, k)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		return out[i].Iface < out[j].Iface
	})
	return out
}

// BackupKeys lists the measurements of the units' backup targets that probes leaves open: one per
// candidate link none of the unit's own targets answered through, each once, in a stable order.
func BackupKeys(units []TableUnit, probes map[ProbeKey]ProbeResult) []ProbeKey {
	var open []TableUnit
	for _, u := range units {
		if len(u.Backup) == 0 {
			continue
		}
		silent := TableUnit{Targets: u.Backup, Iface: map[string]string{}}
		for _, c := range u.Candidates {
			if m, ok := foldTargets(u.Targets, u.Iface[c], probes, 0); !ok || !m.Alive {
				silent.Candidates = append(silent.Candidates, c)
				silent.Iface[c] = u.Iface[c]
			}
		}
		open = append(open, silent)
	}
	var out []ProbeKey
	for _, k := range ProbeKeys(open) {
		if _, done := probes[k]; !done {
			out = append(out, k)
		}
	}
	return out
}

// Measurement is a candidate's standing in one unit after a cycle.
type Measurement struct {
	Alive          bool   `json:"alive"`
	ScoreMs        int    `json:"score_ms"`  // what the latency policy compares: median + loss penalty
	MedianMs       int    `json:"median_ms"` // median handshake over the unit's targets
	LossPct        int    `json:"loss_pct"`
	Source         string `json:"source"` // "probe" | "monitor" | "none" (no kernel link)
	At             int64  `json:"at"`
	ThroughputKbps int64  `json:"throughput_kbps,omitempty"`
	ThroughputAt   int64  `json:"throughput_at,omitempty"`
	// Grace is set on the incumbent's dead measurement while the fall hysteresis still keeps it
	// elected (one cycle without a success is not a death yet).
	Grace bool `json:"grace,omitempty"`
	// Backup: none of the unit's own targets answered through this candidate, a backup one did.
	Backup bool `json:"backup,omitempty"`
	// NoData: it answered, and the unit says it carries no data (TableUnit.NoData).
	NoData bool `json:"no_data,omitempty"`
}

// lossPenaltyMs is what one percent of lost attempts adds to a candidate's score.
const lossPenaltyMs = 10

// measure folds a candidate's per-target results into one Measurement. Dead = not one attempt to
// any target succeeded this cycle; a lossy candidate stays alive and pays for the loss in its score.
func measure(u TableUnit, cand string, probes map[ProbeKey]ProbeResult, now int64) (Measurement, bool) {
	iface := u.Iface[cand]
	if iface == "" {
		return Measurement{Source: "none", At: now}, true
	}
	m, ok := foldTargets(u.Targets, iface, probes, now)
	if ok && m.Alive {
		return m, true
	}
	// Judged by the backup alone, without a penalty for the silent target: the exit carries traffic.
	if b, bok := foldTargets(u.Backup, iface, probes, now); bok && b.Alive {
		b.Backup = true
		return b, true
	}
	return m, ok
}

// foldTargets is measure over one set of targets. ok is false when nothing was measured.
func foldTargets(targets []string, iface string, probes map[ProbeKey]ProbeResult, now int64) (Measurement, bool) {
	attempts, successes := 0, 0
	var medians []int
	for _, t := range targets {
		r, ok := probes[ProbeKey{Iface: iface, Target: t}]
		if !ok || !r.Ran {
			continue
		}
		attempts += r.Attempts
		successes += r.Successes
		if r.Successes > 0 {
			medians = append(medians, r.MedianMs)
		}
	}
	if attempts == 0 {
		return Measurement{}, false // nothing measured: the caller asks the monitor
	}
	m := Measurement{Source: "probe", At: now, LossPct: 100 * (attempts - successes) / attempts}
	if successes > 0 {
		m.Alive = true
		m.MedianMs = Median(medians)
		m.ScoreMs = m.MedianMs + lossPenaltyMs*m.LossPct
	}
	return m, true
}

// Median of xs (the lower middle for an even count); 0 for none.
func Median(xs []int) int {
	if len(xs) == 0 {
		return 0
	}
	s := append([]int(nil), xs...)
	sort.Ints(s)
	return s[(len(s)-1)/2]
}

// TableRoutes is the kernel side of an election.
type TableRoutes interface {
	// Current is the link table's default route goes through now. known=false: the table could not
	// be read, and an unread table is not an empty one, so the unit is skipped this cycle.
	Current(table int) (iface string, known bool)
	// Replace re-points table at iface (`ip route replace default dev <iface> table <N>`).
	Replace(table int, iface string) error
}

// Switch reasons a unit's event log carries.
const (
	ReasonElected   = "elected"   // the table held nothing of ours: first choice, after a restart or an Apply
	ReasonDead      = "dead"      // the incumbent failed its probe
	ReasonFaster    = "faster"    // a candidate beat the incumbent beyond the deadband, held long enough
	ReasonRecovered = "recovered" // a preferred candidate (order or pick) is back
)

// UnitEvent is one committed choice.
type UnitEvent struct {
	Key       UnitKey `json:"-"`
	At        int64   `json:"at"`
	From      string  `json:"from,omitempty"`
	To        string  `json:"to"`
	FromIface string  `json:"from_iface,omitempty"`
	ToIface   string  `json:"to_iface"`
	Reason    string  `json:"reason"`
	Detail    string  `json:"detail,omitempty"`
	Emergency bool    `json:"emergency,omitempty"`
	RTTFrom   int     `json:"rtt_from,omitempty"`
	RTTTo     int     `json:"rtt_to,omitempty"`
	// Wrote is false when the table already held ToIface: the elector adopted it as its choice and
	// wrote nothing.
	Wrote bool `json:"wrote"`
}

// UnitState is what the elector knows about one unit, for an API to read.
type UnitState struct {
	Key          UnitKey                `json:"-"`
	ID           string                 `json:"id"`
	Name         string                 `json:"name"`
	Group        string                 `json:"group,omitempty"`
	Table        int                    `json:"table"`
	Policy       Policy                 `json:"policy"`
	Targets      []string               `json:"targets"`
	Current      string                 `json:"current,omitempty"` // candidate the table holds now, "" if none of them
	CurrentIface string                 `json:"current_iface,omitempty"`
	Since        int64                  `json:"since,omitempty"` // when the elector committed Current
	Reason       string                 `json:"reason,omitempty"`
	Measurements map[string]Measurement `json:"measurements"`
	Events       []UnitEvent            `json:"events"` // oldest first
	// List is set for a routing list's unit: what the list panel shows beyond a group's state.
	List *ListState `json:"list,omitempty"`
}

// unitEventCap bounds each unit's in-memory log.
const unitEventCap = 200

// TableElector keeps the decision state (last switch, failback hold, flap damping) of every unit
// across cycles, plus what an API shows about it. One Runner per unit: a candidate's flap history
// against one set of targets says nothing about another. Tick from one goroutine; State/States may be
// called concurrently.
type TableElector struct {
	mu        sync.Mutex
	runners   map[UnitKey]*Runner
	committed map[UnitKey]string // candidate the elector itself last put into the table
	state     map[UnitKey]*UnitState
	// seeded holds events restored from flash by owner, handed to a unit's state when it first
	// appears (its table may be numbered differently after an Apply, its owner is not).
	seeded map[string][]UnitEvent
	// changed counts list-journal changes, so a persister writes only when there is something new.
	changed uint64
	// snap is what States serves: a copy taken at the end of each Tick, so a reader never waits on
	// a tick that holds mu across `ip` calls on a wedged router (review F14). Guarded by smu.
	smu  sync.Mutex
	snap []UnitState
	// memory is, per group unit's owner, the member the elector last committed. It outlives a unit
	// that an Apply renumbered or a tick did not hand in, and (through memSave, a RAM file) a daemon
	// restart, so the next first sight of the table adopts that member instead of re-electing.
	memory   map[string]string
	memSave  func(map[string]string)
	memDirty bool
	// falls counts the incumbent's consecutive dead probe cycles per unit (fall hysteresis).
	falls map[UnitKey]fallStreak
	// returns holds, per group owner, when the operator asked a manual group to go back to its pick
	// (RequestReturn). Kept until the unit is on the pick or returnWindowMS passed.
	returns map[string]int64
}

// returnWindowMS bounds how long a "switch back" request waits for the pick to be electable.
const returnWindowMS = 2 * 60 * 1000

// RequestReturn asks the manual group unit of owner to go back to its pick now, past
// Config.KeepAfterRecovery and the failback hold. A pick that is not alive is not forced: the request
// lapses after returnWindowMS.
func (e *TableElector) RequestReturn(owner string, now int64) {
	if e == nil || owner == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.returns == nil {
		e.returns = map[string]int64{}
	}
	e.returns[owner] = now
}

// returnCfgLocked is the unit's decision config with a pending switch-back request applied. Caller holds e.mu.
func (e *TableElector) returnCfgLocked(u TableUnit, current string, now int64) Config {
	cfg := u.Cfg
	at, ok := e.returns[u.Key.Owner]
	if !ok {
		return cfg
	}
	if now-at > returnWindowMS || (current != "" && current == u.Pick) || u.Policy != PolicySelector {
		delete(e.returns, u.Key.Owner)
		return cfg
	}
	cfg.KeepAfterRecovery = false
	cfg.FailbackHoldMS = 1 // the operator asked: no hold
	return cfg
}

// The fall hysteresis (Config.FailCycles, default 3): how many consecutive probe cycles without a
// single success make an alive incumbent dead. One lost cycle (a burst of loss, a probe target
// hiccup) used to cut every flow of the group over to another member and back.

// fallStreak is the incumbent's run of dead probe cycles.
type fallStreak struct {
	member string
	n      int
	score  int  // the incumbent's last alive score, held while it is in grace
	scored bool // score is set
}

// NewTableElector returns an elector that has chosen nothing yet.
func NewTableElector() *TableElector {
	return &TableElector{runners: map[UnitKey]*Runner{}, committed: map[UnitKey]string{}, state: map[UnitKey]*UnitState{},
		seeded: map[string][]UnitEvent{}, memory: map[string]string{}, falls: map[UnitKey]fallStreak{}}
}

// SetMemory seeds the remembered elected member per owner (read back from RAM after a restart) and
// sets save, called with a copy of the whole memory at the end of a Tick that changed it, never
// otherwise. save may be nil.
func (e *TableElector) SetMemory(seed map[string]string, save func(map[string]string)) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for owner, member := range seed {
		if owner != "" && member != "" {
			e.memory[owner] = member
		}
	}
	e.memSave = save
}

// Remembered is the member the elector last committed for owner, "" if none.
func (e *TableElector) Remembered(owner string) string {
	if e == nil {
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.memory[owner]
}

func (e *TableElector) rememberLocked(owner, member string) {
	if member == "" || e.memory[owner] == member {
		return
	}
	e.memory[owner] = member
	e.memDirty = true
}

func (e *TableElector) flushMemoryLocked() {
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

// latencyFamily is the policies that elect by measurement, where the order of the members says
// nothing about which one should hold the table.
func latencyFamily(p Policy) bool {
	return p == PolicyLatency || p == PolicyThroughput || p == PolicyMixed
}

// adoptableLocked is the candidate a table already holds that the elector takes as its incumbent when
// it has none of its own (first sight after a restart, a renumbering Apply, a reseed): the member it
// remembers electing, when alive (latency-type policies only: for an ordered or manual group the order
// or the pick is the rule), or any alive member the policy would keep if it were the incumbent (inside
// the latency tolerance, the throughput deadband, the first alive in order, the pick). The normal
// tolerance and failback-hold rules then decide whether it moves. "" = elect now.
func (e *TableElector) adoptableLocked(u TableUnit, current string, health []MemberHealth, now int64) string {
	c := u.CandidateFor(current)
	if c == "" {
		return ""
	}
	alive := false
	for _, h := range health {
		if h.ID == c {
			alive = h.Alive
		}
	}
	if !alive {
		return ""
	}
	if latencyFamily(u.Policy) && e.memory[u.Key.Owner] == c {
		return c
	}
	if want, _ := ideal(DecideInput{Policy: u.Policy, Members: health, Current: c, Now: now, Cfg: u.Cfg, Pick: u.Pick}); want == c {
		return c
	}
	return ""
}

// graceLocked applies the fall hysteresis to the incumbent: a member that held the table alive becomes
// dead only after u.Cfg.FailCycles (default 3) consecutive fresh probe cycles without a success. Until then it stays
// alive in health with its last good score, and its measurement is marked Grace. A dead verdict not
// from this unit's probes (the monitor, no kernel link) and a link known to be down are immediate.
func (e *TableElector) graceLocked(u TableUnit, incumbent string, health []MemberHealth, ms, prev map[string]Measurement, now int64) {
	if incumbent == "" {
		delete(e.falls, u.Key)
		return
	}
	s := e.falls[u.Key]
	if s.member != incumbent {
		s = fallStreak{member: incumbent}
	}
	i := -1
	for j := range health {
		if health[j].ID == incumbent {
			i = j
		}
	}
	if i < 0 {
		delete(e.falls, u.Key)
		return
	}
	m := ms[incumbent]
	if p, ok := prev[incumbent]; ok && p.Alive && s.n == 0 && !s.scored {
		s.score, s.scored = p.ScoreMs, true // adopted or committed before this streak's state existed
	}
	switch {
	case health[i].Alive:
		s.n, s.score, s.scored = 0, health[i].LatencyMs, true
	case m.Source != "probe" || m.NoData || u.LinkDown[incumbent] || u.Iface[incumbent] == "":
		s.n = u.Cfg.failCycles()
	case m.At == now:
		s.n++ // a fresh cycle without a success
	}
	// A verdict carried from an earlier pass (carryUnmeasured) counts no new cycle.
	e.falls[u.Key] = s
	if health[i].Alive || s.n < 1 || s.n >= u.Cfg.failCycles() {
		return
	}
	// The last good score holds for the whole grace: a worse one would let a "faster" member take the
	// table by the optimisation path before the hysteresis ran out.
	score := unmeasuredScoreMs
	if s.scored {
		score = s.score
	}
	health[i].Alive, health[i].LatencyMs = true, score
	m.Grace = true
	ms[incumbent] = m
}

// Committed is the candidate the elector last put into key's table, "" if none.
func (e *TableElector) Committed(key UnitKey) string {
	if e == nil {
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.committed[key]
}

// States is every unit's state as the last Tick left it, ordered by key. It never waits for a running
// Tick. The slices and maps inside are shared between callers: read them, do not change them.
func (e *TableElector) States() []UnitState {
	if e == nil {
		return nil
	}
	e.smu.Lock()
	defer e.smu.Unlock()
	return append([]UnitState(nil), e.snap...)
}

// publishLocked takes the snapshot States serves. Caller holds e.mu.
func (e *TableElector) publishLocked() {
	snap := e.statesLocked()
	e.smu.Lock()
	e.snap = snap
	e.smu.Unlock()
}

func (e *TableElector) statesLocked() []UnitState {
	out := make([]UnitState, 0, len(e.state))
	for _, s := range e.state {
		c := *s
		c.Targets = append([]string(nil), s.Targets...)
		c.Events = append([]UnitEvent(nil), s.Events...)
		c.Measurements = make(map[string]Measurement, len(s.Measurements))
		for k, v := range s.Measurements {
			c.Measurements[k] = v
		}
		c.List = s.List.clone()
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// HealthFor is the health a unit decides over, per candidate in order, with the measurement behind
// each. A candidate with no link, or one that is down, is dead; one whose probes did not run defers to fallback (the
// endpoint monitor, may be nil).
func HealthFor(u TableUnit, probes map[ProbeKey]ProbeResult, fallback HealthSource, now int64) ([]MemberHealth, map[string]Measurement) {
	out := make([]MemberHealth, 0, len(u.Candidates))
	ms := make(map[string]Measurement, len(u.Candidates))
	var monitored map[string]MemberHealth
	for _, c := range u.Candidates {
		if m, ok := measure(u, c, probes, now); ok {
			ms[c] = m
			out = append(out, MemberHealth{ID: c, Alive: m.Alive, LatencyMs: m.ScoreMs})
			continue
		}
		if monitored == nil {
			monitored = map[string]MemberHealth{}
			if fallback != nil {
				for _, h := range fallback.MemberHealth(u.Candidates) {
					monitored[h.ID] = h
				}
			}
		}
		h := monitored[c]
		h.ID = c
		ms[c] = Measurement{Alive: h.Alive, ScoreMs: h.LatencyMs, MedianMs: h.LatencyMs, Source: "monitor", At: now}
		out = append(out, h)
	}
	// Whatever was measured, or the monitor still says: nothing can be routed into a link that is down.
	for i := range out {
		if c := out[i].ID; u.LinkDown[c] {
			out[i].Alive, out[i].Down = false, true
			m := ms[c]
			m.Alive = false
			ms[c] = m
		}
	}
	// The monitor's latency is a ping to the endpoint's own target, not a handshake to this unit's
	// targets: compared against probe scores it let an unmeasured tunnel that answers ping but drops
	// traffic win as "fastest" (review F6). When any candidate was measured, an unmeasured one keeps
	// its alive verdict but is never preferred.
	probed := false
	for _, m := range ms {
		probed = probed || m.Source == "probe"
	}
	if probed {
		for i := range out {
			if m := ms[out[i].ID]; m.Source == "monitor" && out[i].Alive {
				out[i].LatencyMs = unmeasuredScoreMs
				m.ScoreMs = unmeasuredScoreMs
				ms[out[i].ID] = m
			}
		}
	}
	applyNoData(u, out, ms)
	// Throughput is independent of this cycle's latency measurement: its own timestamp controls
	// freshness. Attach it without changing Alive, the latency score, or the monitor fallback above.
	for i := range out {
		s := u.Throughput[out[i].ID]
		out[i].ThroughputKbps, out[i].ThroughputAt = s.ThroughputKbps, s.ThroughputAt
		m := ms[out[i].ID]
		m.ThroughputKbps, m.ThroughputAt = s.ThroughputKbps, s.ThroughputAt
		ms[out[i].ID] = m
	}
	return out, ms
}

// applyNoData makes the unit's NoData candidates dead, unless nothing else works: a tunnel in doubt is
// better than none, and the doubt may be the download address's.
func applyNoData(u TableUnit, health []MemberHealth, ms map[string]Measurement) {
	other := false
	for _, h := range health {
		other = other || h.Alive && !u.NoData[h.ID]
	}
	if !other {
		return
	}
	for i := range health {
		if id := health[i].ID; health[i].Alive && u.NoData[id] {
			m := ms[id]
			m.Alive, m.NoData = false, true
			ms[id], health[i].Alive = m, false
		}
	}
}

// carryUnmeasured keeps dead a candidate this pass did not measure, while it measured others, when
// its own last measurement found it dead, whatever the monitor says of it. The probe cycle has a time budget, and with
// many dead links some keys get no attempt in a pass. The monitor judges an endpoint by its own ping
// target, so it called alive a member the group's probe had found dead one pass earlier, and an
// ordered or manual group, which do not compare scores, moved to it over a member measured alive.
// A candidate never measured still defers to the monitor.
func carryUnmeasured(health []MemberHealth, ms, prev map[string]Measurement) {
	probed := false
	for _, m := range ms {
		probed = probed || m.Source == "probe"
	}
	if !probed {
		return
	}
	for i := range health {
		id := health[i].ID
		cur := ms[id]
		p, ok := prev[id]
		// Only a dead verdict is carried. A member last measured alive keeps the monitor's word and
		// the unmeasured score: carried as alive it would hide a death the monitor has seen since,
		// and its old score would let a latency group prefer a member nothing measured this pass.
		if cur.Source != "monitor" || !ok || p.Source != "probe" || p.Alive || p.NoData {
			continue
		}
		p.ThroughputKbps, p.ThroughputAt = cur.ThroughputKbps, cur.ThroughputAt
		ms[id] = p
		health[i].Alive, health[i].LatencyMs = p.Alive, p.ScoreMs
	}
}

// unmeasuredScoreMs is the score of a candidate this cycle did not measure while others were: worse
// than any measured one (a 3 s timeout plus the full loss penalty stays below it), so it is kept as a
// working fallback and never chosen over a measured tunnel.
const unmeasuredScoreMs = 1 << 20

// Tick decides every unit once and re-points the tables that should move, returning the events it
// committed. Units absent from units are forgotten, so a table an Apply retired or renumbered starts
// clean if it comes back.
func (e *TableElector) Tick(units []TableUnit, probes map[ProbeKey]ProbeResult, fallback HealthSource, routes TableRoutes, now int64) []UnitEvent {
	if e == nil || routes == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	defer e.publishLocked()
	live := map[UnitKey]bool{}
	var out []UnitEvent
	for _, u := range units {
		live[u.Key] = true
		st := e.state[u.Key]
		if st == nil && u.List != nil {
			st = e.renumberedLocked(u.Key)
		}
		if st == nil {
			st = &UnitState{Key: u.Key, ID: u.Key.String()}
			if seed := e.seeded[u.Key.Owner]; len(seed) > 0 {
				st.Events = trimEvents(append([]UnitEvent(nil), seed...), u.eventCap())
				delete(e.seeded, u.Key.Owner)
			}
			e.state[u.Key] = st
		}
		st.Name, st.Group, st.Table, st.Policy = u.Name, u.Group, u.Key.Table, u.Policy
		st.Targets = append([]string(nil), u.Targets...)
		if u.List != nil {
			out = append(out, e.tickListLocked(u, st, probes, fallback, routes, now)...)
			continue
		}
		current, known := routes.Current(u.Key.Table)
		if !known {
			continue
		}
		health, measurements := HealthFor(u, probes, fallback, now)
		carryUnmeasured(health, measurements, st.Measurements)
		prev := st.Measurements
		st.Measurements = measurements
		r := e.runners[u.Key]
		if r == nil {
			r = NewRunner()
			e.runners[u.Key] = r
		}
		// The elector's incumbent is the member it put into the table itself. A table holding anything
		// else — the member Apply pinned, a route left from before a restart, a link that is not a
		// candidate — is adopted only when that member is the one this elector remembers electing, or
		// one the policy would keep anyway (adoptableLocked); otherwise the policy's choice commits now
		// instead of after a failback hold spent on a compile-time pin. Re-electing from scratch with
		// no tolerance made every restart and Apply a coin flip between two members a few ms apart, and
		// each flip broke every flow of the group.
		incumbent := ""
		if c := e.committed[u.Key]; c != "" && u.Iface[c] == current {
			incumbent = c
		}
		if incumbent == "" {
			if c := e.adoptableLocked(u, current, health, now); c != "" {
				incumbent = c
				e.committed[u.Key] = c
				ev := UnitEvent{
					Key: u.Key, At: now, From: c, To: c, FromIface: current, ToIface: current,
					Reason: ReasonElected, Detail: "adopted the member the table holds",
					RTTFrom: measurements[c].MedianMs, RTTTo: measurements[c].MedianMs,
				}
				st.Since, st.Reason = now, ev.Reason
				st.Events = trimEvents(append(st.Events, ev), unitEventCap)
				out = append(out, ev)
			}
		}
		if incumbent != "" {
			e.rememberLocked(u.Key.Owner, incumbent)
		}
		e.graceLocked(u, incumbent, health, measurements, prev, now)
		sel := &tableSelector{key: u.Key, unit: u, current: current, incumbent: incumbent, routes: routes}
		spec := GroupSpec{ID: u.Key.String(), Policy: u.Policy, Members: u.Candidates, Cfg: e.returnCfgLocked(u, u.CandidateFor(current), now), Pick: u.Pick}
		for _, sw := range r.Tick([]GroupSpec{spec}, staticHealth(health), sel, now) {
			from := u.CandidateFor(current)
			ev := UnitEvent{
				Key: u.Key, At: now, From: from, To: sw.To, FromIface: current, ToIface: u.Iface[sw.To],
				Reason: switchReason(u.Policy, incumbent, from, measurements), Detail: sw.Reason,
				Emergency: sw.Emergency, RTTFrom: measurements[from].MedianMs, RTTTo: measurements[sw.To].MedianMs,
				Wrote: sel.wrote,
			}
			e.committed[u.Key] = sw.To
			e.rememberLocked(u.Key.Owner, sw.To)
			st.Since, st.Reason = now, ev.Reason
			st.Events = trimEvents(append(st.Events, ev), unitEventCap)
			out = append(out, ev)
		}
		now2, _ := routes.Current(u.Key.Table)
		st.CurrentIface, st.Current = now2, u.CandidateFor(now2)
	}
	for k := range e.state {
		if !live[k] {
			delete(e.runners, k)
			delete(e.committed, k)
			delete(e.state, k)
			delete(e.falls, k)
		}
	}
	// The memory is kept for owners not handed in this tick: that is exactly the unit an Apply
	// renumbered or a tick briefly lost, which must find it again.
	e.flushMemoryLocked()
	return out
}

// Reseed puts a member back into a unit's table that holds none, and returns the units it wrote. After a
// Tick it runs over the same units and routes.
//
// The kernel drops a table's route with its device (a tunnel restarted, an interface bounced), and Tick
// writes only a member that answered its check address. While the check addresses are silent (a tunnel
// into a private network, a router without DNS) nothing put the route back: the table stayed empty until
// the next Apply, so the unit's traffic was blocked under a kill switch and left by the provider without
// one. A list decides on its own cycle only, minutes apart, with the same gap even while its tunnels work.
// An Apply seeds the table without asking anyone; this is that seed. It may also run without a Tick, when a
// device went down between two of them.
//
// The member that held the table comes first, then the operator's choice, then the order; one that worked
// at its last measurement goes before one that did not. Only a member whose link is up is written. A list
// that emptied its table because every tunnel is dead (on_all_down wan/block) keeps it empty.
func (e *TableElector) Reseed(units []TableUnit, routes TableRoutes, up func(iface string) bool) []TableUnit {
	if e == nil || routes == nil || up == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []TableUnit
	for _, u := range units {
		st := e.state[u.Key]
		if st == nil {
			if u.List != nil {
				continue // Tick has not seen it: whether it keeps its table empty is not known
			}
			st = &UnitState{} // a group right after an Apply: no measurements, the order decides
		}
		if u.List != nil && st.List != nil && st.List.AllDown && u.List.OnAllDown != "keep" {
			continue
		}
		if current, known := routes.Current(u.Key.Table); !known || current != "" {
			continue
		}
		c := e.reseedChoiceLocked(u, st, up)
		if c == "" || routes.Replace(u.Key.Table, u.Iface[c]) != nil {
			continue
		}
		st.Current, st.CurrentIface = c, u.Iface[c]
		out = append(out, u)
	}
	if len(out) > 0 {
		e.publishLocked()
	}
	return out
}

func (e *TableElector) reseedChoiceLocked(u TableUnit, st *UnitState, up func(iface string) bool) string {
	order := []string{e.committed[u.Key], e.memory[u.Key.Owner], u.Pick}
	if u.List != nil {
		order = []string{u.List.Pinned, e.committed[u.Key]}
	}
	order = append(order, u.Candidates...)
	second := ""
	for _, c := range order {
		iface := u.Iface[c]
		if iface == "" || !slices.Contains(u.Candidates, c) || u.List != nil && slices.Contains(u.List.Excluded, c) || !up(iface) {
			continue
		}
		if st.Measurements[c].Alive {
			return c
		}
		if second == "" {
			second = c
		}
	}
	return second
}

// renumberedLocked moves a list unit's state to its new table when an Apply renumbered it (review
// F12): list tables are numbered after every other egress, so one new egress shifts them all. The list
// is the same list; its journal, failure counts, dwell and hold carry over instead of starting empty
// (which also made its first cycle on the new table a first cycle again). A list has one table, so any
// other key of the same owner is the old one. nil when there is none. Caller holds e.mu.
func (e *TableElector) renumberedLocked(key UnitKey) *UnitState {
	for old, st := range e.state {
		if old.Owner != key.Owner || old == key || st.List == nil {
			continue
		}
		st.Key, st.ID = key, key.String()
		e.state[key] = st
		if r := e.runners[old]; r != nil {
			// The runner keys its timers by the unit's string; carry them under the new one.
			if v, ok := r.lastSwitch[old.String()]; ok {
				r.lastSwitch[key.String()] = v
				delete(r.lastSwitch, old.String())
			}
			if v, ok := r.pending[old.String()]; ok {
				r.pending[key.String()] = v
				delete(r.pending, old.String())
			}
			e.runners[key] = r
		}
		if c, ok := e.committed[old]; ok {
			e.committed[key] = c
		}
		delete(e.state, old)
		delete(e.runners, old)
		delete(e.committed, old)
		for i := range st.Events {
			st.Events[i].Key = key
		}
		return st
	}
	return nil
}

func switchReason(p Policy, incumbent, from string, ms map[string]Measurement) string {
	switch {
	case incumbent == "" && (from == "" || ms[from].Alive):
		return ReasonElected
	case from != "" && !ms[from].Alive:
		return ReasonDead
	case p == PolicyLatency || p == PolicyThroughput || p == PolicyMixed:
		return ReasonFaster
	default:
		return ReasonRecovered
	}
}

// staticHealth hands Runner.Tick health that was measured before the tick.
type staticHealth []MemberHealth

func (h staticHealth) MemberHealth(ids []string) []MemberHealth {
	by := make(map[string]MemberHealth, len(h))
	for _, m := range h {
		by[m.ID] = m
	}
	out := make([]MemberHealth, 0, len(ids))
	for _, id := range ids {
		m := by[id]
		m.ID = id
		out = append(out, m)
	}
	return out
}

// tableSelector is the Runner's Selector over one routing table.
type tableSelector struct {
	key       UnitKey
	unit      TableUnit
	current   string
	incumbent string
	routes    TableRoutes
	wrote     bool
}

func (s *tableSelector) Selections() map[string]string {
	return map[string]string{s.key.String(): s.incumbent}
}

func (s *tableSelector) Select(_ string, member string) error {
	iface := s.unit.Iface[member]
	if iface == "" {
		return fmt.Errorf("candidate %q has no kernel link", member)
	}
	if iface == s.current {
		return nil // already there: adopt it, write nothing
	}
	if err := s.routes.Replace(s.key.Table, iface); err != nil {
		return err
	}
	s.wrote = true
	return nil
}

// Interrupt does nothing on the kernel plane. The route is looked up per packet, so an existing flow's
// next packet already leaves by the new link; one the old link's NAT rewrote breaks there and the
// client reconnects. Keeping such flows on the old link is a later stage's job (two tables per unit).
func (s *tableSelector) Interrupt(string) error { return nil }
