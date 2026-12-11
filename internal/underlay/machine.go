// Package underlay is the cascade carrier failover: a tunnel that rides over another tunnel (its
// carrier) is moved to the next working carrier when the one under it dies, and onto the direct path
// (the ISP) only when none works and the operator allowed it. It ports the KeeneticOS shell watchdog
// rs-bridge v3 into a pure state machine: the clock, the probes and every change to the router come in
// through interfaces, so the whole decision logic runs in tests with fakes.
//
// The loop, as v3 runs it:
//   - every 30 s the tunnel itself is pinged through its own interface (the probe address is the
//     server's tunnel address): that goes end to end over whatever carries the tunnel, so it also
//     proves the carrier passes the tunnel's port. Two misses in a row start a failover;
//   - the failed carrier is quarantined; the candidates are the paths that are up and reach the server,
//     Paths[0] first, then the rest by RTT; quarantined ones are skipped; direct comes last, if allowed
//     and no kill switch forbids it;
//   - after each switch the tunnel has 40 s to answer; a carrier that does not is quarantined and the
//     next one is tried; when nothing answers the tunnel is down and the search runs again when the
//     first quarantine expires;
//   - leaving the direct path, the server's replies arriving outside the new carrier are dropped for
//     20 s: the server keeps answering the old source address for a while (a sticky source);
//   - away from Paths[0], Paths[0] is tried again every Retry, and a failed try reverts;
//   - a carrier chosen by hand holds until the next failure.
package underlay

import (
	"context"
	"sort"
	"strings"
	"time"
)

// Direct is the direct path's id: the ISP, no carrier.
const Direct = "direct"

// DirectToken stands for the direct path in the health event log's From/To, where every other value
// is a display name: a reserved value the panel and the bot translate ("the direct path", "напрямую")
// instead of printing a bare English word.
const DirectToken = "@direct"

// Event kinds (API.md history[].kind).
const (
	KindFail   = "fail"   // a carrier was tried and did not carry the tunnel; it stays where it was
	KindSwitch = "switch" // the tunnel moved to another carrier after a failure
	KindDirect = "direct" // the tunnel moved to the direct path after every carrier failed
	KindDown   = "down"   // nothing carries the tunnel
	KindBack   = "back"   // the tunnel is back on Paths[0]
	KindManual = "manual" // a carrier chosen by hand
)

// Path is one carrier candidate.
type Path struct {
	ID   string
	Name string
}

// Config is one carried tunnel as the profile describes it.
type Config struct {
	ID, Name string
	Paths    []Path // preference order
	// Direct allows the ISP as the last resort; DirectBlocked forbids it anyway (a kill switch).
	Direct, DirectBlocked bool
	Retry, Quarantine     time.Duration
	// ExitName and ExitDetail describe where the tunnel itself leads, for the panel's diagram.
	ExitName, ExitDetail string
}

// Timing is the loop's cadence. Zero fields take v3's values (DefaultTiming).
type Timing struct {
	Probe       time.Duration // between tunnel probes while steady
	Misses      int           // missed probes in a row that start a failover
	Verify      time.Duration // how long a new carrier has to make the tunnel answer
	VerifyFirst time.Duration // the first check after a switch
	VerifyEvery time.Duration // between checks while verifying
	Hold        time.Duration // the WAN drop when leaving the direct path
	Measure     time.Duration // between path measurements while steady
	DownCheck   time.Duration // between path measurements while nothing carries the tunnel
	DownSearch  time.Duration // the longest wait for a full search (direct included) while down
	CmdRetry    time.Duration // the wait before a change the router did not take is sent again
	// HandshakeWait and VerifyNoHandshake shorten a hopeless proof: when the tunnel's handshake has not
	// moved HandshakeWait after the switch, the new carrier is not passing it, and the proof ends
	// VerifyNoHandshake after it began instead of Verify (an Env that is a Handshaker only).
	HandshakeWait     time.Duration
	VerifyNoHandshake time.Duration
}

// DefaultTiming is v3's cadence.
var DefaultTiming = Timing{Probe: 30 * time.Second, Misses: 2, Verify: 40 * time.Second,
	VerifyFirst: 2 * time.Second, VerifyEvery: 2 * time.Second, Hold: 20 * time.Second, Measure: time.Minute,
	DownCheck: 60 * time.Second, DownSearch: 5 * time.Minute, CmdRetry: 10 * time.Second,
	HandshakeWait: 12 * time.Second, VerifyNoHandshake: 25 * time.Second}

func (t Timing) withDefaults() Timing {
	d := DefaultTiming
	set := func(dst *time.Duration, v time.Duration) {
		if v > 0 {
			*dst = v
		}
	}
	set(&d.Probe, t.Probe)
	set(&d.Verify, t.Verify)
	set(&d.VerifyFirst, t.VerifyFirst)
	set(&d.VerifyEvery, t.VerifyEvery)
	set(&d.Hold, t.Hold)
	set(&d.Measure, t.Measure)
	set(&d.DownCheck, t.DownCheck)
	set(&d.DownSearch, t.DownSearch)
	set(&d.CmdRetry, t.CmdRetry)
	set(&d.HandshakeWait, t.HandshakeWait)
	set(&d.VerifyNoHandshake, t.VerifyNoHandshake)
	if t.Misses > 0 {
		d.Misses = t.Misses
	}
	return d
}

// Probe is one measurement. Ran false means nothing was measured (the probe could not run), which is
// neither an answer nor a miss.
type Probe struct {
	OK    bool
	RTTms int
	Ran   bool
	// Reason says why a path is not usable (or why nothing was measured), for the panel: "no reply
	// through nwg1", "dials a private address", "ping not found". "" when it answered.
	Reason string
}

// Env measures. Both calls block for the length of a ping.
type Env interface {
	// ProbeTunnel pings the probe address through the tunnel's own interface.
	ProbeTunnel(ctx context.Context) Probe
	// ProbePath reports whether a carrier is up and reaches the tunnel's server through itself (and
	// is safe to use: it does not itself ride inside the carried tunnel).
	ProbePath(ctx context.Context, pathID string) Probe
}

// Handshaker is an Env that can read the tunnel's last handshake: zero time for none yet; ok false when
// it cannot be read. With it a carrier that does not pass the tunnel is given up sooner.
type Handshaker interface {
	LastHandshake(ctx context.Context) (at time.Time, ok bool)
}

// Actuator changes the router. Nothing else in this package does.
//
// An error from Carry or Direct means the change was NOT made (the router was busy with an Apply,
// refused the command, or could not be reached): the machine keeps its state, quarantines nothing,
// tells nobody, and sends the change again later. Only a change that was made and did not make the
// tunnel answer counts against a carrier.
type Actuator interface {
	// Carry moves the tunnel onto pathID (peer `connect via` and the host route, together).
	Carry(ctx context.Context, pathID string) error
	// Direct moves the tunnel onto the direct path.
	Direct(ctx context.Context) error
	// HoldWAN starts dropping the server's replies that arrive outside the carrier via: set when
	// leaving the direct path, released Timing.Hold later.
	HoldWAN(ctx context.Context, via string) error
	// ReleaseWAN removes every hold this tunnel may have left: the one HoldWAN inserted, deleted with
	// exactly the arguments that inserted it, and any stale one from an earlier run. Idempotent; an
	// error means a hold may still be in place, and the machine calls it again.
	ReleaseWAN(ctx context.Context) error
	// Align makes the host route to the server agree with carrier (a path id, Direct, or another
	// interface's name): v3's "static route realigned". A no-op when it already does.
	Align(ctx context.Context, carrier string) error
	// Current is the carrier the router has now: a path id, Direct, or another interface's name; ok
	// false when it cannot be read.
	Current(ctx context.Context) (carrier string, ok bool)
}

// Event is one entry of the tunnel's history. From and To are carrier ids ("" none, Direct); the
// names are resolved at the time.
type Event struct {
	At               time.Time
	Kind             string
	From, To         string
	FromName, ToName string
	TookS            int
	// Recovered marks the event that ends a "down": the tunnel answers again.
	Recovered bool
}

type phase int

const (
	phaseInit phase = iota
	phaseSteady
	phaseVerify
)

type mode int

const (
	modeFailover mode = iota
	modeRetry
	modeRevert
	modeManual
	modeLeave // off the direct path onto any live carrier (direct is the last resort)
)

// verify is the carrier being proved.
type verify struct {
	target    string
	mode      mode
	prev      string    // where the tunnel was before (a retry reverts there)
	origin    string    // the carrier whose failure started this search
	started   time.Time // the failure (first miss) or the request that started it
	next      time.Time // next check
	deadline  time.Time
	cmdAt     time.Time // the change was not made: send it again at this time
	cmdTries  int       // changes to target the router did not take in a row
	hsAt      time.Time // when to look whether the handshake moved; zero once looked (or no Handshaker)
	hs0       time.Time // the handshake when the proof began
	hsOK      bool      // hs0 was read
	skipped   []string  // candidates passed over because the router did not take them (not failed)
	queue     []string  // candidates left, in order (failover)
	triedDire bool      // direct was tried in this search
}

const historyCap = 20
const beatsCap = 20

// holdRetry is the wait before a hold that could not be released is released again.
const holdRetry = 5 * time.Second

// holdProblem opens the problem text of a release that failed; a later release that works takes the
// text back.
const holdProblem = "the WAN hold could not be released: "

// Machine is one carried tunnel's state. It is not safe for concurrent use: Controller drives it.
type Machine struct {
	cfg    Config
	timing Timing
	env    Env
	act    Actuator
	// OnEvent receives every history event as it happens (the daemon's log and the bot).
	OnEvent func(Event)

	phase    phase
	active   string // the carrier the tunnel is on: path id, Direct, or "" when nothing carries it
	physical string // the carrier last set on the router (commanded and taken, or read)
	since    time.Time
	pinned   bool
	down     bool
	reconfig bool   // the configuration changed: re-plan the return to Paths[0] at the next step
	problem  string // the last change the router did not take, "" once one is taken

	fails     int
	firstMiss time.Time
	nextProbe time.Time
	tunnelMs  int
	beats     []bool

	measured      map[string]Probe
	nextMeasure   time.Time
	quarantine    map[string]time.Time // carrier -> until
	failed        map[string]bool      // failed and not seen working since
	retryAt       time.Time
	retryFails    int // automatic retries of Paths[0] that failed in a row
	retryRefused  int // automatic retries in a row whose change the router did not take
	downRetryAt   time.Time
	nextDownCheck time.Time
	holdUntil     time.Time // a hold to release at this time (also a release owed after an error)

	v       *verify
	pending []request
	history []Event
}

type request struct {
	retry  bool
	target string // select
}

// NewMachine builds a machine; it reads the router's current carrier on its first Step.
func NewMachine(cfg Config, t Timing, env Env, act Actuator) *Machine {
	return &Machine{cfg: cfg, timing: t.withDefaults(), env: env, act: act,
		measured: map[string]Probe{}, quarantine: map[string]time.Time{}, failed: map[string]bool{}}
}

// SetConfig replaces the tunnel's configuration (a profile edit). Quarantines and measurements of
// paths still listed are kept; a removed path that carries the tunnel now stays until the next switch.
// A new Paths[0], a kill switch or a direct path switched off take effect at the next step.
func (m *Machine) SetConfig(cfg Config) {
	m.cfg = cfg
	m.reconfig = true
}

// CheckNow makes the next step read the carrier, realign the host route and probe without waiting
// for the probe period (an Apply may just have created the tunnel on the direct path).
func (m *Machine) CheckNow() { m.nextProbe = time.Time{} }

// Config returns the configuration in use.
func (m *Machine) Config() Config { return m.cfg }

// Select asks for a carrier by hand (a path id or Direct). It takes effect on the next Step.
func (m *Machine) Select(target string) { m.pending = append(m.pending, request{target: target}) }

// RetryNow asks for a try of Paths[0] on the next Step.
func (m *Machine) RetryNow() { m.pending = append(m.pending, request{retry: true}) }

// Close releases what the machine holds on the router (a WAN hold); the controller calls it when it
// stops, however it stops.
func (m *Machine) Close(ctx context.Context) error {
	err := m.act.ReleaseWAN(ctx)
	if err == nil {
		m.holdUntil = time.Time{}
	}
	return err
}

func (m *Machine) preferred() string {
	if len(m.cfg.Paths) == 0 {
		return ""
	}
	return m.cfg.Paths[0].ID
}

func (m *Machine) isPath(id string) bool {
	for _, p := range m.cfg.Paths {
		if p.ID == id {
			return true
		}
	}
	return false
}

func (m *Machine) name(id string) string {
	switch id {
	case "":
		return ""
	case Direct:
		return Direct
	}
	for _, p := range m.cfg.Paths {
		if p.ID == id {
			if p.Name != "" {
				return p.Name
			}
			return id
		}
	}
	return id
}

func (m *Machine) directUsable() bool { return m.cfg.Direct && !m.cfg.DirectBlocked }

func (m *Machine) quarantined(id string, now time.Time) bool {
	until, ok := m.quarantine[id]
	return ok && now.Before(until)
}

func (m *Machine) emit(e Event) {
	e.FromName, e.ToName = m.name(e.From), m.name(e.To)
	m.history = append([]Event{e}, m.history...)
	if len(m.history) > historyCap {
		m.history = m.history[:historyCap]
	}
	if m.OnEvent != nil {
		m.OnEvent(e)
	}
}

func (m *Machine) beat(ok bool, rtt int) {
	m.beats = append(m.beats, ok)
	if len(m.beats) > beatsCap {
		m.beats = m.beats[len(m.beats)-beatsCap:]
	}
	if ok {
		m.tunnelMs = rtt
	} else {
		m.tunnelMs = 0
	}
}

// Step advances the machine to now and returns when it wants the next Step. It may block for the
// probes and router commands it runs.
func (m *Machine) Step(ctx context.Context, now time.Time) time.Time {
	m.releaseHold(ctx, now)
	if m.reconfig && m.phase != phaseInit {
		m.reconfig = false
		m.replan(now)
		// A kill switch turned on changes what the host route must be: realign now, not a probe later.
		m.nextProbe = now
	}
	switch m.phase {
	case phaseInit:
		m.init(ctx, now)
	case phaseVerify:
		m.stepVerify(ctx, now)
	default:
		m.stepSteady(ctx, now)
	}
	return m.next(now)
}

// replan follows a configuration change: a new Paths[0] is gone back to at the next retry, now.
func (m *Machine) replan(now time.Time) {
	switch {
	case m.down || m.active == "":
	case m.active == m.preferred():
		m.retryAt = time.Time{}
	case m.active == Direct && !m.directUsable():
		m.retryAt = now // leave it at once (stepSteady enforces it too)
	case !m.pinned && m.retryAt.IsZero():
		m.retryAt = now
	}
}

func (m *Machine) next(now time.Time) time.Time {
	var at time.Time
	pick := func(t time.Time) {
		if !t.IsZero() && (at.IsZero() || t.Before(at)) {
			at = t
		}
	}
	if m.phase == phaseVerify && m.v != nil {
		pick(m.v.next)
		pick(m.v.deadline)
		pick(m.v.cmdAt)
		pick(m.v.hsAt)
	} else {
		pick(m.nextProbe)
		if !m.pinned {
			pick(m.retryAt)
		}
		if m.down {
			pick(m.downRetryAt)
			pick(m.nextDownCheck)
		}
	}
	pick(m.holdUntil)
	if len(m.pending) > 0 && m.phase == phaseSteady {
		at = now
	}
	if !at.After(now) {
		at = now.Add(time.Second)
	}
	return at
}

// releaseHold removes the WAN hold when its time is up. A release that fails is tried again shortly:
// a hold left behind would drop the server's replies on every other carrier for good.
func (m *Machine) releaseHold(ctx context.Context, now time.Time) {
	if m.holdUntil.IsZero() || now.Before(m.holdUntil) {
		return
	}
	if err := m.act.ReleaseWAN(ctx); err != nil {
		m.holdUntil = now.Add(holdRetry)
		m.problem = holdProblem + err.Error()
		return
	}
	m.holdUntil = time.Time{}
	if strings.HasPrefix(m.problem, holdProblem) {
		m.problem = "" // released after all: the complaint is over
	}
}

func (m *Machine) init(ctx context.Context, now time.Time) {
	m.phase = phaseSteady
	m.reconfig = false
	m.since = now
	m.nextProbe = now
	// A hold an earlier run left behind (a crash, a kill) goes first.
	if err := m.act.ReleaseWAN(ctx); err != nil {
		m.holdUntil = now.Add(holdRetry)
	}
	if cur, ok := m.act.Current(ctx); ok {
		m.active, m.physical = cur, cur
	}
	m.measure(ctx, now)
	switch {
	case m.active == m.preferred():
	case m.active == Direct || m.active == "":
		// The direct path is the last resort: a daemon that starts on it (or cannot tell) looks for
		// a carrier at once rather than after a whole retry period.
		m.retryAt = now
	default:
		m.retryAt = now.Add(m.cfg.Retry)
	}
}

// follow adopts a carrier someone else set (the panel's NDM page, a person on the console): v3's "follow
// reality". The machine's own pending decisions start from there.
func (m *Machine) follow(ctx context.Context, now time.Time) {
	cur, ok := m.act.Current(ctx)
	if !ok || cur == m.physical || m.down {
		return
	}
	m.active, m.physical, m.since = cur, cur, now
	m.pinned = false
	switch {
	case cur == m.preferred():
		m.retryAt = time.Time{}
	case cur == Direct:
		m.retryAt = now
	default:
		m.retryAt = now.Add(m.cfg.Retry)
	}
}

func (m *Machine) stepSteady(ctx context.Context, now time.Time) {
	if len(m.pending) > 0 {
		req := m.pending[0]
		m.pending = m.pending[1:]
		if m.handle(ctx, now, req) {
			return
		}
	}
	if !now.Before(m.nextProbe) {
		m.follow(ctx, now)
		if !m.down && m.active != "" {
			// The host route must follow the carrier, or the carrier setting is decoration (v3).
			if err := m.act.Align(ctx, m.active); err != nil {
				m.problem = "the host route could not be realigned: " + err.Error()
			}
		}
		m.nextProbe = now.Add(m.timing.Probe)
		p := m.env.ProbeTunnel(ctx)
		if p.Ran {
			m.beat(p.OK, p.RTTms)
			if p.OK {
				m.fails = 0
				if m.down {
					m.recover(now)
				}
			} else {
				if m.fails == 0 {
					m.firstMiss = now
				}
				m.fails++
			}
		}
	}
	if m.down {
		m.stepDown(ctx, now)
		return
	}
	if m.fails >= m.timing.Misses {
		m.startFailover(ctx, now, m.firstMiss)
		return
	}
	// On the direct path behind a kill switch (or with direct switched off): off it now, pin or not.
	if m.active == Direct && !m.directUsable() {
		m.startLeave(ctx, now)
		return
	}
	if !m.pinned && !m.retryAt.IsZero() && !now.Before(m.retryAt) && m.active != m.preferred() {
		if m.active == Direct {
			m.startLeave(ctx, now)
		} else {
			m.startRetry(ctx, now, false)
		}
		return
	}
	if !now.Before(m.nextMeasure) {
		m.measure(ctx, now)
	}
}

// stepDown looks for a carrier while nothing carries the tunnel: the paths are measured every
// DownCheck (v3 ran a whole failover every minute), a search starts as soon as one answers, and a full
// search (direct included) runs at the latest every DownSearch.
func (m *Machine) stepDown(ctx context.Context, now time.Time) {
	// Left on the direct path by a search that ran out, and the direct path is no longer allowed (a
	// kill switch turned on since): off it now, not at the next full search.
	if m.physical == Direct && !m.directUsable() && m.preferred() != "" {
		if err := m.act.Carry(ctx, m.preferred()); err == nil {
			m.physical = m.preferred()
		} else {
			m.problem = "could not take the tunnel off the direct path: " + err.Error()
		}
	}
	if !m.downRetryAt.IsZero() && !now.Before(m.downRetryAt) {
		m.startFailover(ctx, now, m.firstMiss)
		return
	}
	if now.Before(m.nextDownCheck) {
		return
	}
	m.nextDownCheck = now.Add(m.timing.DownCheck)
	m.measure(ctx, now)
	if len(m.candidates(now)) > 0 {
		m.startFailover(ctx, now, m.firstMiss)
	}
}

// handle runs one request; true when it started a switch.
func (m *Machine) handle(ctx context.Context, now time.Time, req request) bool {
	if req.retry {
		return m.startRetry(ctx, now, true)
	}
	t := req.target
	if t == m.active && !m.down {
		m.pinned = true
		m.retryAt = time.Time{}
		return false
	}
	if t == Direct && !m.directUsable() || t != Direct && !m.isPath(t) {
		return false
	}
	from := m.active
	m.emit(Event{At: now, Kind: KindManual, From: from, To: t})
	m.pinned = true
	m.begin(ctx, now, &verify{target: t, mode: modeManual, prev: from, origin: from, started: now})
	return true
}

// recover ends a "down": the tunnel answers through whatever was last set.
func (m *Machine) recover(now time.Time) {
	m.down = false
	m.downRetryAt, m.nextDownCheck = time.Time{}, time.Time{}
	m.active, m.since = m.physical, now
	kind := KindSwitch
	if m.physical == Direct {
		kind = KindDirect
	}
	m.emit(Event{At: now, Kind: kind, To: m.physical, TookS: secs(now.Sub(m.firstMiss)), Recovered: true})
	m.afterSuccess(now, m.physical)
}

func secs(d time.Duration) int {
	if d < 0 {
		return 0
	}
	return int((d + time.Second/2) / time.Second)
}

// measure probes every path; the results rank the candidates and feed the panel.
func (m *Machine) measure(ctx context.Context, now time.Time) {
	for _, p := range m.cfg.Paths {
		r := m.env.ProbePath(ctx, p.ID)
		m.measured[p.ID] = r
		if r.Ran && r.OK && !m.quarantined(p.ID, now) {
			delete(m.failed, p.ID)
		}
	}
	m.nextMeasure = now.Add(m.timing.Measure)
}

// candidates are the carriers to try, best first: Paths[0] when it is alive, then the other live paths
// by RTT. A quarantined path, a dead one and the ones in skip are left out.
func (m *Machine) candidates(now time.Time, skip ...string) []string {
	out := []string{}
	type live struct {
		id  string
		rtt int
	}
	var rest []live
	for i, p := range m.cfg.Paths {
		skipped := false
		for _, s := range skip {
			if s == p.ID {
				skipped = true
			}
		}
		r := m.measured[p.ID]
		if skipped || m.quarantined(p.ID, now) || !r.Ran || !r.OK {
			continue
		}
		if i == 0 {
			out = append(out, p.ID)
			continue
		}
		rest = append(rest, live{p.ID, r.RTTms})
	}
	sort.SliceStable(rest, func(i, j int) bool { return rest[i].rtt < rest[j].rtt })
	for _, l := range rest {
		out = append(out, l.id)
	}
	return out
}

func (m *Machine) startFailover(ctx context.Context, now, started time.Time) {
	origin := m.active
	if m.down {
		origin = ""
	}
	m.pinned = false
	m.fails = 0
	if origin != "" {
		m.quarantine[origin] = now.Add(m.cfg.Quarantine)
		m.failed[origin] = true
	}
	m.measure(ctx, now)
	if started.IsZero() {
		started = now
	}
	v := &verify{mode: modeFailover, prev: origin, origin: origin, started: started,
		queue: m.candidates(now, origin)}
	m.advance(ctx, now, v)
}

// startLeave moves the tunnel off the direct path onto the best live carrier, Paths[0] first, then
// the rest by RTT: direct is the last resort, not a place to wait for Paths[0] alone. With nothing
// live it stays on direct and looks again after a measurement period, unless the direct path is not
// allowed any more (a kill switch): then nothing may carry it over the ISP, and it is parked.
func (m *Machine) startLeave(ctx context.Context, now time.Time) {
	m.measure(ctx, now)
	queue := m.candidates(now)
	if len(queue) == 0 {
		if m.directUsable() {
			m.retryAt = now.Add(m.timing.Measure)
			return
		}
		m.park(ctx, now, &verify{origin: Direct, started: now})
		return
	}
	v := &verify{mode: modeLeave, prev: Direct, origin: Direct, started: now, queue: queue}
	m.advance(ctx, now, v)
}

// park enforces "never over the ISP" when nothing can carry the tunnel: it is set onto Paths[0]
// anyway (whose host route, behind a kill switch, is not withdrawn when the path is down) and is down.
func (m *Machine) park(ctx context.Context, now time.Time, v *verify) {
	if m.physical == Direct && !m.directUsable() && m.preferred() != "" {
		if err := m.act.Carry(ctx, m.preferred()); err == nil {
			m.physical = m.preferred()
		} else {
			m.problem = "could not take the tunnel off the direct path: " + err.Error()
		}
	}
	m.giveUp(now, v)
}

// advance tries the next candidate of a failover, then direct, then gives up.
func (m *Machine) advance(ctx context.Context, now time.Time, v *verify) {
	if len(v.queue) > 0 {
		v.target, v.queue = v.queue[0], v.queue[1:]
		m.begin(ctx, now, v)
		return
	}
	if !v.triedDire && m.directUsable() && !m.quarantined(Direct, now) {
		v.triedDire = true
		v.target = Direct
		if v.mode == modeLeave {
			v.mode = modeRevert // back where it was: no news
		}
		m.begin(ctx, now, v)
		return
	}
	m.park(ctx, now, v)
}

func (m *Machine) giveUp(now time.Time, v *verify) {
	m.v = nil
	m.phase = phaseSteady
	wasDown := m.down
	m.down, m.active, m.since = true, "", now
	m.fails = 0
	m.nextProbe = now.Add(m.timing.Probe)
	m.retryAt = time.Time{}
	// A full search again when the first quarantine ends, and within DownSearch at the latest; the
	// paths are measured every DownCheck in between (stepDown).
	next := now.Add(m.timing.DownSearch)
	for _, until := range m.quarantine {
		if until.After(now) && until.Before(next) {
			next = until
		}
	}
	m.downRetryAt = next
	m.nextDownCheck = now.Add(m.timing.DownCheck)
	if !wasDown {
		m.emit(Event{At: now, Kind: KindDown, From: v.origin, TookS: secs(now.Sub(v.started))})
	}
}

func (m *Machine) startRetry(ctx context.Context, now time.Time, manual bool) bool {
	want := m.preferred()
	if want == "" || (want == m.active && !m.down) {
		m.retryAt = time.Time{}
		return false
	}
	if !manual && m.quarantined(want, now) {
		// It failed recently: not before its quarantine ends.
		m.retryAt = m.quarantine[want]
		return false
	}
	r := m.env.ProbePath(ctx, want)
	m.measured[want] = r
	if !manual && (!r.Ran || !r.OK) {
		// v3: "preferred cannot reach the server now"; the next try is a retry period away.
		m.retryAt = now.Add(m.cfg.Retry)
		return false
	}
	if manual {
		m.pinned = false
	}
	from := m.active
	if m.down {
		from = ""
	}
	m.begin(ctx, now, &verify{target: want, mode: modeRetry, prev: from, origin: from, started: now})
	return true
}

// retryBackoff is the wait after the n-th automatic retry in a row that failed: Retry, then twice and
// four times it, so a path that answers ICMP but never carries the tunnel is not tried (and the tunnel
// not cut) every period forever.
func (m *Machine) retryBackoff(n int) time.Duration {
	d := m.cfg.Retry
	for i := 1; i < n && i < 3; i++ {
		d *= 2
	}
	return d
}

// begin commands the switch to v.target and starts proving it. A change the router does not take
// counts against nobody: it is sent again later (a retry is simply given up until the next period).
func (m *Machine) begin(ctx context.Context, now time.Time, v *verify) {
	m.v = v
	m.phase = phaseVerify
	v.cmdAt = time.Time{}
	leavingDirect := m.physical == Direct && v.target != Direct
	var err error
	if v.target == Direct {
		err = m.act.Direct(ctx)
	} else {
		if leavingDirect {
			// Whatever HoldWAN returns, a release is owed: an insert that timed out may still land.
			_ = m.act.HoldWAN(ctx, v.target)
			m.holdUntil = now.Add(m.timing.Hold)
		}
		err = m.act.Carry(ctx, v.target)
	}
	if err != nil {
		m.problem = err.Error()
		if leavingDirect {
			m.holdUntil = now // still on direct: its replies must not be dropped
		}
		m.notTaken(now, v)
		return
	}
	v.cmdTries = 0
	m.problem = ""
	m.retryRefused = 0
	m.physical = v.target
	if !m.down {
		m.active, m.since = v.target, now
	}
	wait := time.Duration(0)
	if leavingDirect {
		wait = m.timing.Hold
	}
	v.next = now.Add(wait + m.timing.VerifyFirst)
	v.deadline = now.Add(wait + m.timing.Verify)
	v.hsAt = time.Time{}
	if h, ok := m.env.(Handshaker); ok {
		v.hs0, v.hsOK = h.LastHandshake(ctx)
		v.hsAt = now.Add(wait + m.timing.HandshakeWait)
	}
}

// cmdTriesMax is how often a change to one carrier is sent before the search passes it over.
const cmdTriesMax = 3

// notTaken handles a change the router did not take. Nothing is quarantined and nobody is told: a
// retry of Paths[0] is simply given up until later; a manual choice is sent again a few times and then
// dropped; a search sends it again a few times, then tries the next candidate, and when every
// candidate was passed over this way starts the round again instead of declaring the tunnel down
// (an Apply holding the router for minutes is not a dead carrier).
func (m *Machine) notTaken(now time.Time, v *verify) {
	v.cmdTries++
	switch {
	case v.mode == modeRetry:
		m.v = nil
		m.phase = phaseSteady
		// The first refusal is tried again a DownCheck later (an Apply may have held the router); the
		// ones after it back off like failed retries, so a change the router never takes is not sent
		// (and the host route not moved and put back) every minute forever.
		m.retryRefused++
		m.retryAt = now.Add(m.timing.DownCheck)
		if m.retryRefused > 1 {
			if d := m.retryBackoff(m.retryRefused - 1); d > m.timing.DownCheck {
				m.retryAt = now.Add(d)
			}
		}
		return
	case v.cmdTries < cmdTriesMax:
	case v.mode == modeManual:
		m.v = nil
		m.phase = phaseSteady
		m.pinned = false
		return
	case len(v.queue) > 0:
		v.skipped = append(v.skipped, v.target)
		v.target, v.queue, v.cmdTries = v.queue[0], v.queue[1:], 0
		v.cmdAt = now
		return
	case len(v.skipped) > 0:
		v.skipped = append(v.skipped, v.target)
		v.target, v.queue, v.skipped, v.cmdTries = v.skipped[0], v.skipped[1:], nil, 0
	default:
		v.cmdTries = 0
	}
	v.cmdAt = now.Add(m.timing.CmdRetry)
}

func (m *Machine) stepVerify(ctx context.Context, now time.Time) {
	v := m.v
	if v == nil {
		m.phase = phaseSteady
		return
	}
	if !v.cmdAt.IsZero() {
		if !now.Before(v.cmdAt) {
			m.begin(ctx, now, v)
		}
		return
	}
	if !now.Before(v.next) {
		p := m.env.ProbeTunnel(ctx)
		if p.Ran {
			m.beat(p.OK, p.RTTms)
		}
		if p.Ran && p.OK {
			m.verified(now)
			return
		}
		v.next = now.Add(m.timing.VerifyEvery)
	}
	// No handshake since the switch began: the carrier is not passing the tunnel; prove it shorter.
	if !v.hsAt.IsZero() && !now.Before(v.hsAt) {
		start := v.hsAt.Add(-m.timing.HandshakeWait)
		v.hsAt = time.Time{}
		if h, ok := m.env.(Handshaker); ok && v.hsOK {
			if hs, ok := h.LastHandshake(ctx); ok && !hs.After(v.hs0) {
				if short := start.Add(m.timing.VerifyNoHandshake); short.Before(v.deadline) {
					v.deadline = short
				}
			}
		}
	}
	if !now.Before(v.deadline) {
		m.verifyFailed(ctx, now)
	}
}

func (m *Machine) verified(now time.Time) {
	v := m.v
	m.v = nil
	m.phase = phaseSteady
	wasDown := m.down
	m.down = false
	m.downRetryAt, m.nextDownCheck = time.Time{}, time.Time{}
	m.active, m.since = v.target, now
	m.fails = 0
	m.nextProbe = now.Add(m.timing.Probe)
	delete(m.failed, v.target)
	took := secs(now.Sub(v.started))
	switch v.mode {
	case modeFailover:
		kind := KindSwitch
		if v.target == Direct {
			kind = KindDirect
		}
		m.emit(Event{At: now, Kind: kind, From: v.origin, To: v.target, TookS: took, Recovered: wasDown})
	case modeRetry, modeLeave:
		kind := KindBack
		if v.target != m.preferred() {
			kind = KindSwitch
		}
		m.emit(Event{At: now, Kind: kind, From: v.prev, To: v.target, TookS: took, Recovered: wasDown})
	case modeManual, modeRevert:
		// The manual choice was logged when it was made; a revert was logged with the failed try.
		if wasDown {
			m.emit(Event{At: now, Kind: KindSwitch, To: v.target, TookS: took, Recovered: true})
		}
	}
	if v.target == m.preferred() {
		m.retryFails = 0
	}
	if v.mode == modeRevert && m.retryFails > 0 {
		m.retryAt = now.Add(m.retryBackoff(m.retryFails))
	} else {
		m.afterSuccess(now, v.target)
	}
	if v.mode == modeManual {
		m.pinned = true
		m.retryAt = time.Time{}
	}
}

func (m *Machine) afterSuccess(now time.Time, at string) {
	switch {
	case at == m.preferred():
		m.retryAt = time.Time{}
	case at == Direct:
		// Direct is the last resort: carriers are looked at again after a measurement period.
		m.retryAt = now.Add(m.timing.Measure)
	default:
		m.retryAt = now.Add(m.cfg.Retry)
	}
}

func (m *Machine) verifyFailed(ctx context.Context, now time.Time) {
	v := m.v
	m.quarantine[v.target] = now.Add(m.cfg.Quarantine)
	m.failed[v.target] = true
	switch v.mode {
	case modeRetry:
		m.retryFails++
		if v.prev == "" || v.prev == Direct && !m.directUsable() {
			// Nothing carried it before the try, or the direct path it came from was closed
			// meanwhile (a kill switch): the search goes on as after a failure.
			m.emit(Event{At: now, Kind: KindFail, From: v.target})
			v.mode, v.queue = modeFailover, m.candidates(now, v.target)
			m.advance(ctx, now, v)
			return
		}
		if m.retryFails == 1 {
			// Told once; the backed-off tries after it fail the same way and are not news.
			m.emit(Event{At: now, Kind: KindFail, From: v.target, To: v.prev})
		}
		back := &verify{target: v.prev, mode: modeRevert, prev: v.prev, origin: v.prev, started: now}
		m.begin(ctx, now, back)
	case modeRevert:
		// The carrier it came from died meanwhile: a failure like any other.
		m.pinned = false
		m.measure(ctx, now)
		nv := &verify{mode: modeFailover, prev: v.target, origin: v.target, started: v.started,
			queue: m.candidates(now, v.target)}
		m.advance(ctx, now, nv)
	case modeManual:
		m.emit(Event{At: now, Kind: KindFail, From: v.target, To: v.prev})
		m.pinned = false
		m.measure(ctx, now)
		nv := &verify{mode: modeFailover, prev: v.target, origin: v.target, started: v.started,
			queue: m.candidates(now, v.target)}
		m.advance(ctx, now, nv)
	default:
		if v.target == Direct {
			v.triedDire = true
		}
		m.advance(ctx, now, v)
	}
}
