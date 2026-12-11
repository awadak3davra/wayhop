package underlay

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// world is a fake router: which carrier is set, which carriers are up (reach the server) and which
// actually carry the tunnel end to end.
type world struct {
	current string
	up      map[string]int  // path -> RTT; absent = down
	carries map[string]bool // carrier -> the tunnel answers through it
	refuse  map[string]bool // Carry returns an error
	noRun   bool            // probes cannot run
	busy    bool            // every Carry/Direct is refused (an Apply holds the router)
	cmds    []string
	holds   []string
	held    bool
	// releaseFails is how many ReleaseWAN calls fail before one succeeds.
	releaseFails int
	route        string // the carrier the host route names
	aligns       []string
}

func (w *world) ProbeTunnel(context.Context) Probe {
	if w.noRun {
		return Probe{}
	}
	if w.carries[w.current] {
		return Probe{OK: true, RTTms: 150, Ran: true}
	}
	return Probe{Ran: true}
}

func (w *world) ProbePath(_ context.Context, id string) Probe {
	rtt, ok := w.up[id]
	return Probe{OK: ok, RTTms: rtt, Ran: true}
}

func (w *world) Carry(_ context.Context, id string) error {
	w.cmds = append(w.cmds, "via "+id)
	if w.busy || w.refuse[id] {
		return errors.New("refused")
	}
	w.current, w.route = id, id
	return nil
}

func (w *world) Direct(context.Context) error {
	w.cmds = append(w.cmds, "direct")
	if w.busy {
		return errors.New("an Apply is running")
	}
	w.current = Direct
	return nil
}

func (w *world) HoldWAN(_ context.Context, via string) error {
	w.holds = append(w.holds, "hold "+via)
	w.held = true
	return nil
}

func (w *world) ReleaseWAN(context.Context) error {
	if w.releaseFails > 0 {
		w.releaseFails--
		return errors.New("iptables busy")
	}
	if w.held {
		w.holds = append(w.holds, "release")
	}
	w.held = false
	return nil
}

func (w *world) Align(_ context.Context, carrier string) error {
	if w.route != carrier {
		w.aligns = append(w.aligns, carrier)
		w.route = carrier
	}
	return nil
}

func (w *world) Current(context.Context) (string, bool) { return w.current, w.current != "" }

type rig struct {
	t      *testing.T
	w      *world
	m      *Machine
	now    time.Time
	next   time.Time
	events []Event
}

var t0 = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func newRig(t *testing.T, direct bool) *rig {
	w := &world{current: "ru1",
		up:      map[string]int{"ru1": 60, "ru2": 90, "nl": 40},
		carries: map[string]bool{"ru1": true, "ru2": true, "nl": true, Direct: true},
		refuse:  map[string]bool{}}
	cfg := Config{ID: "ca", Name: "CA-house-AWG3.1",
		Paths:  []Path{{"ru1", "RU 1"}, {"ru2", "RU 2"}, {"nl", "NL-AWG"}},
		Direct: direct, Retry: 30 * time.Minute, Quarantine: 15 * time.Minute}
	r := &rig{t: t, w: w, now: t0}
	r.m = NewMachine(cfg, Timing{}, w, w)
	r.m.OnEvent = func(e Event) { r.events = append(r.events, e) }
	r.next = r.m.Step(context.Background(), r.now)
	return r
}

// run steps the machine at the times it asks for until d has passed.
func (r *rig) run(d time.Duration) {
	end := r.now.Add(d)
	for i := 0; i < 100000; i++ {
		if r.next.After(end) {
			r.now = end
			return
		}
		r.now = r.next
		r.next = r.m.Step(context.Background(), r.now)
	}
	r.t.Fatal("machine never settled")
}

func (r *rig) kinds() string {
	var s []string
	for _, e := range r.events {
		s = append(s, e.Kind+":"+e.From+">"+e.To)
	}
	return strings.Join(s, " ")
}

func (r *rig) view() TunnelView { return r.m.View(r.now) }

func (r *rig) pathState(id string) string {
	for _, p := range r.view().Paths {
		if p.ID == id {
			return p.State
		}
	}
	return "?"
}

func TestSteadyOnPreferred(t *testing.T) {
	r := newRig(t, true)
	r.run(time.Hour)
	if len(r.events) != 0 || len(r.w.cmds) != 0 {
		t.Fatalf("a healthy tunnel changed something: %s %v", r.kinds(), r.w.cmds)
	}
	v := r.view()
	if v.State != "ok" || v.Active != "ru1" || v.ActiveName != "RU 1" || v.NextRetry != 0 || v.TunnelMs != 150 {
		t.Fatalf("view %+v", v)
	}
	if len(v.Beats) != beatsCap || !v.Beats[len(v.Beats)-1] {
		t.Fatalf("beats %v", v.Beats)
	}
}

// Two misses fail over; the failed carrier is quarantined; the rest are ranked by RTT (nl 40 < ru2 90).
func TestFailoverRanksByRTT(t *testing.T) {
	r := newRig(t, true)
	r.run(5 * time.Minute)
	r.w.carries["ru1"] = false
	delete(r.w.up, "ru1")
	r.run(25 * time.Second) // at most one probe, so at most one miss
	if len(r.w.cmds) != 0 {
		t.Fatalf("one miss switched: %v", r.w.cmds)
	}
	r.run(2 * time.Minute)
	if !slices.Equal(r.w.cmds, []string{"via nl"}) {
		t.Fatalf("cmds %v", r.w.cmds)
	}
	if got := r.kinds(); got != "switch:ru1>nl" {
		t.Fatalf("events %s", got)
	}
	e := r.events[0]
	if e.FromName != "RU 1" || e.ToName != "NL-AWG" || e.TookS < 30 || e.TookS > 75 {
		t.Fatalf("event %+v", e)
	}
	v := r.view()
	if v.State != "fallback" || v.Active != "nl" || v.NextRetry == 0 || r.pathState("ru1") != PathQuarantine {
		t.Fatalf("view %+v", v)
	}
	if len(r.w.holds) != 0 {
		t.Fatal("WAN hold set while not leaving direct")
	}
}

// Paths[0] goes first whatever its RTT when it is the candidate (here after the active fallback dies).
func TestFailoverPrefersFirstPath(t *testing.T) {
	r := newRig(t, true)
	r.w.current = "ru2"
	r.m = NewMachine(r.m.cfg, Timing{}, r.w, r.w)
	r.m.OnEvent = func(e Event) { r.events = append(r.events, e) }
	r.w.up["ru1"] = 500
	r.next = r.m.Step(context.Background(), r.now)
	r.m.retryAt = time.Time{} // keep the retry out of this test
	r.w.carries["ru2"] = false
	r.run(3 * time.Minute)
	if len(r.w.cmds) == 0 || r.w.cmds[0] != "via ru1" {
		t.Fatalf("cmds %v", r.w.cmds)
	}
}

// A candidate that does not carry the tunnel within 40 s is quarantined and the next is tried.
func TestFailoverSkipsCandidateThatDoesNotCarry(t *testing.T) {
	r := newRig(t, true)
	r.w.carries["ru1"], r.w.carries["nl"] = false, false
	r.run(4 * time.Minute)
	if !slices.Equal(r.w.cmds, []string{"via nl", "via ru2"}) {
		t.Fatalf("cmds %v", r.w.cmds)
	}
	if got := r.kinds(); got != "switch:ru1>ru2" {
		t.Fatalf("events %s", got)
	}
	if r.pathState("nl") != PathQuarantine {
		t.Fatalf("nl %s", r.pathState("nl"))
	}
}

// Every carrier dead: direct last, with the WAN hold when it leaves direct again later.
func TestAllDeadGoesDirectThenBack(t *testing.T) {
	r := newRig(t, true)
	for _, p := range []string{"ru1", "ru2", "nl"} {
		r.w.carries[p] = false
	}
	r.run(5 * time.Minute)
	if got := r.kinds(); got != "direct:ru1>direct" {
		t.Fatalf("events %s (cmds %v)", got, r.w.cmds)
	}
	if v := r.view(); v.State != "direct" || v.Direct.State != "active" {
		t.Fatalf("view %+v", v)
	}
	// ru1 comes back; the retry 30 min later finds it, holds the WAN for 20 s and returns.
	r.w.carries["ru1"] = true
	r.run(31 * time.Minute)
	if !strings.HasSuffix(r.kinds(), "back:direct>ru1") {
		t.Fatalf("events %s", r.kinds())
	}
	if !slices.Equal(r.w.holds, []string{"hold ru1", "release"}) || r.w.held {
		t.Fatalf("holds %v", r.w.holds)
	}
	if v := r.view(); v.State != "ok" || v.NextRetry != 0 {
		t.Fatalf("view %+v", v)
	}
}

// Direct not allowed, or blocked by a kill switch: everything dead is "down", reported once, and the
// search runs again when the first quarantine expires.
func TestAllDeadNoDirectIsDown(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		r := newRig(t, blocked) // direct allowed only where a kill switch blocks it
		r.m.cfg.DirectBlocked = blocked
		for _, p := range []string{"ru1", "ru2", "nl", Direct} {
			r.w.carries[p] = false
		}
		r.run(10 * time.Minute)
		if slices.Contains(r.w.cmds, "direct") {
			t.Fatalf("blocked=%v: went direct %v", blocked, r.w.cmds)
		}
		if got := r.kinds(); got != "down:ru1>" {
			t.Fatalf("blocked=%v: events %s", blocked, got)
		}
		v := r.view()
		if v.State != "down" || v.Active != "" || v.NextRetry == 0 {
			t.Fatalf("view %+v", v)
		}
		if blocked && v.Direct.State != "blocked" {
			t.Fatalf("direct %+v", v.Direct)
		}
		// Quarantine expiry: ru2 works again and is taken by the next search.
		r.w.carries["ru2"] = true
		n := len(r.w.cmds)
		r.run(15 * time.Minute)
		if v := r.view(); v.Active != "ru2" {
			t.Fatalf("after quarantine: %+v cmds %v", v, r.w.cmds[n:])
		}
		last := r.events[len(r.events)-1]
		if last.Kind != KindSwitch || !last.Recovered || last.To != "ru2" {
			t.Fatalf("recovery event %+v", last)
		}
	}
}

// The tunnel comes back by itself while down: a recovery through whatever was set last.
func TestDownRecoversInPlace(t *testing.T) {
	r := newRig(t, false)
	for _, p := range []string{"ru1", "ru2", "nl"} {
		r.w.carries[p] = false
	}
	r.run(6 * time.Minute)
	if r.view().State != "down" {
		t.Fatalf("not down: %s", r.kinds())
	}
	r.w.carries[r.w.current] = true
	r.run(time.Minute)
	last := r.events[len(r.events)-1]
	if !last.Recovered || r.view().State == "down" {
		t.Fatalf("no recovery: %s", r.kinds())
	}
}

// The retry of Paths[0] that fails reverts to where the tunnel was, and quarantines Paths[0].
func TestRetryRevertsOnFailure(t *testing.T) {
	r := newRig(t, true)
	r.w.carries["ru1"] = false
	r.run(3 * time.Minute) // on nl now
	r.w.up["ru1"] = 60     // reachable, but does not carry the tunnel
	r.run(31 * time.Minute)
	want := []string{"via nl", "via ru1", "via nl"}
	if !slices.Equal(r.w.cmds, want) {
		t.Fatalf("cmds %v want %v", r.w.cmds, want)
	}
	if got := r.kinds(); got != "switch:ru1>nl fail:ru1>nl" {
		t.Fatalf("events %s", got)
	}
	v := r.view()
	if v.Active != "nl" || r.pathState("ru1") != PathQuarantine || v.NextRetry <= r.now.UnixMilli() {
		t.Fatalf("view %+v", v)
	}
}

// A retry of a Paths[0] that cannot even reach the server changes nothing and waits another period.
func TestRetrySkipsUnreachablePreferred(t *testing.T) {
	r := newRig(t, true)
	r.w.carries["ru1"] = false
	delete(r.w.up, "ru1")
	r.run(3 * time.Minute)
	n := len(r.w.cmds)
	r.run(31 * time.Minute)
	if len(r.w.cmds) != n {
		t.Fatalf("unreachable preferred tried: %v", r.w.cmds[n:])
	}
}

// "Retry now" tries Paths[0] at once, quarantine or not.
func TestRetryNow(t *testing.T) {
	r := newRig(t, true)
	r.w.carries["ru1"] = false
	r.run(3 * time.Minute)
	r.w.carries["ru1"] = true
	r.m.RetryNow()
	r.next = r.now
	r.run(time.Minute)
	if got := r.kinds(); got != "switch:ru1>nl back:nl>ru1" {
		t.Fatalf("events %s", got)
	}
}

// A manual choice pins until the next failure: no automatic retry, then normal failover.
func TestManualPin(t *testing.T) {
	r := newRig(t, true)
	r.m.Select("ru2")
	r.next = r.now
	r.run(time.Minute)
	v := r.view()
	if v.Active != "ru2" || !v.Pinned || v.NextRetry != 0 || r.kinds() != "manual:ru1>ru2" {
		t.Fatalf("view %+v events %s", v, r.kinds())
	}
	r.run(2 * time.Hour)
	if r.view().Active != "ru2" {
		t.Fatalf("pin did not hold: %v", r.w.cmds)
	}
	r.w.carries["ru2"] = false
	r.run(3 * time.Minute)
	v = r.view()
	if v.Pinned || v.Active != "ru1" {
		t.Fatalf("after failure: %+v (%s)", v, r.kinds())
	}
}

// A manual choice that does not carry is a failure: logged, unpinned, and the search finds a carrier.
func TestManualFailureFallsBack(t *testing.T) {
	r := newRig(t, true)
	r.w.carries["ru2"] = false
	r.m.Select("ru2")
	r.next = r.now
	r.run(3 * time.Minute)
	v := r.view()
	if v.Pinned || v.Active != "ru1" || !strings.HasPrefix(r.kinds(), "manual:ru1>ru2 fail:ru2>ru1") {
		t.Fatalf("view %+v events %s", v, r.kinds())
	}
}

// Quarantine ends after its period: the path is standby again and a later failover may take it.
func TestQuarantineExpires(t *testing.T) {
	r := newRig(t, true)
	r.w.carries["ru1"] = false
	r.run(3 * time.Minute)
	if r.pathState("ru1") != PathQuarantine {
		t.Fatal("not quarantined")
	}
	until := r.view().Paths[0].Until
	if until == 0 {
		t.Fatal("no until")
	}
	r.run(16 * time.Minute)
	if s := r.pathState("ru1"); s == PathQuarantine {
		t.Fatalf("still quarantined: %s", s)
	}
	// nl dies; ru1 is reachable again and preferred, so it is taken.
	r.w.carries["ru1"] = true
	r.w.carries["nl"] = false
	r.run(3 * time.Minute)
	if r.view().Active != "ru1" {
		t.Fatalf("active %s, cmds %v", r.view().Active, r.w.cmds)
	}
}

// A router that refuses the change is a failed candidate at once.
func TestCarryRefusedMovesOn(t *testing.T) {
	r := newRig(t, true)
	r.w.carries["ru1"] = false
	r.w.refuse["nl"] = true
	r.run(3 * time.Minute)
	if r.view().Active != "ru2" {
		t.Fatalf("active %s cmds %v", r.view().Active, r.w.cmds)
	}
}

// A probe that cannot run is no miss.
func TestProbeThatCannotRunIsNoMiss(t *testing.T) {
	r := newRig(t, true)
	r.w.noRun = true
	r.run(time.Hour)
	if len(r.w.cmds) != 0 {
		t.Fatalf("switched on no measurement: %v", r.w.cmds)
	}
}

// Someone set another carrier on the router: the machine follows it.
func TestFollowsReality(t *testing.T) {
	r := newRig(t, true)
	r.w.current = "nl"
	r.run(time.Minute)
	if v := r.view(); v.Active != "nl" || v.State != "fallback" {
		t.Fatalf("view %+v", v)
	}
}

// Starting on the direct path, Paths[0] is tried at once.
func TestStartOnDirectTriesPreferred(t *testing.T) {
	r := newRig(t, true)
	r.w.current = Direct
	r.m = NewMachine(r.m.cfg, Timing{}, r.w, r.w)
	r.m.OnEvent = func(e Event) { r.events = append(r.events, e) }
	r.next = r.m.Step(context.Background(), r.now)
	r.run(time.Minute)
	if r.view().Active != "ru1" || r.kinds() != "back:direct>ru1" {
		t.Fatalf("view %+v events %s", r.view(), r.kinds())
	}
}

func TestHistoryCapAndOrder(t *testing.T) {
	r := newRig(t, true)
	for i := 0; i < 30; i++ {
		r.m.emit(Event{At: t0.Add(time.Duration(i) * time.Second), Kind: KindSwitch, From: "ru1", To: "nl"})
	}
	h := r.view().History
	if len(h) != historyCap || h[0].At < h[1].At || h[0].From != "RU 1" || h[0].To != "NL-AWG" {
		t.Fatalf("history %+v", h[:2])
	}
}

func TestDedup(t *testing.T) {
	var d Dedup
	e := Event{At: t0, Kind: KindSwitch, From: "ru1", To: "nl"}
	if d.Repeat("ca", e) {
		t.Fatal("first event is a repeat")
	}
	e.At = t0.Add(9 * time.Minute)
	if !d.Repeat("ca", e) {
		t.Fatal("repeat inside 10 min not caught")
	}
	if d.Repeat("other", e) {
		t.Fatal("another tunnel's event counted as a repeat")
	}
	e.At = t0.Add(11 * time.Minute)
	if d.Repeat("ca", e) {
		t.Fatal("event after the window held back")
	}
}

func TestControllerSelectChecks(t *testing.T) {
	r := newRig(t, false)
	c := NewController(r.m, func() time.Time { return r.now })
	c.view = r.m.View(r.now)
	if _, err := c.Select("ghost", 0); !errors.Is(err, ErrUnknownPath) {
		t.Fatalf("ghost: %v", err)
	}
	if _, err := c.Select(Direct, 0); !errors.Is(err, ErrPathDown) {
		t.Fatalf("direct not allowed: %v", err)
	}
	delete(r.w.up, "ru2")
	r.m.measure(context.Background(), r.now)
	c.view = r.m.View(r.now)
	if _, err := c.Select("ru2", 0); !errors.Is(err, ErrPathDown) {
		t.Fatalf("down path: %v", err)
	}
	// A good choice is queued and taken by the next step.
	go func() {
		time.Sleep(10 * time.Millisecond)
		c.step(context.Background())
	}()
	v, err := c.Select("nl", 2*time.Second)
	if err != nil || !v.Pinned || v.Active != "nl" {
		t.Fatalf("select: %v %+v", err, v)
	}
}

// --- review findings (REVIEW_LOGIC.md) ---

func newRigOn(t *testing.T, direct bool, on string, mut func(*Config)) *rig {
	r := newRig(t, direct)
	r.w.current, r.w.route = on, on
	cfg := r.m.cfg
	if mut != nil {
		mut(&cfg)
	}
	r.m = NewMachine(cfg, Timing{}, r.w, r.w)
	r.m.OnEvent = func(e Event) { r.events = append(r.events, e) }
	r.next = r.m.Step(context.Background(), r.now)
	return r
}

// #1: a hold that cannot be released is released again until it is; a stale hold is swept at start
// and on Close.
func TestHoldReleaseIsRetried(t *testing.T) {
	r := newRigOn(t, true, Direct, nil)
	r.w.releaseFails = 3
	r.run(2 * time.Minute)
	if r.w.held {
		t.Fatalf("hold left in place: %v", r.w.holds)
	}
	if r.view().Active != "ru1" {
		t.Fatalf("active %s", r.view().Active)
	}
	r.w.held = true // a hold some earlier run left behind
	if err := r.m.Close(context.Background()); err != nil || r.w.held {
		t.Fatal("Close did not release")
	}
	w := &world{current: "ru1", held: true, up: map[string]int{}, carries: map[string]bool{"ru1": true}}
	m := NewMachine(r.m.cfg, Timing{}, w, w)
	m.Step(context.Background(), t0)
	if w.held {
		t.Fatal("init did not sweep a stale hold")
	}
}

// A start that cannot tell yet whether an earlier run left a hold (the router is not readable) asks
// again until it can, and the complaint it showed meanwhile ends with the release.
func TestStaleHoldIsSweptOnceTheRouterAnswers(t *testing.T) {
	r := newRig(t, true)
	w := &world{current: "ru1", held: true, releaseFails: 2,
		up: map[string]int{"ru1": 60}, carries: map[string]bool{"ru1": true}}
	m := NewMachine(r.m.cfg, Timing{}, w, w)
	now := t0
	next := m.Step(context.Background(), now) // the start's sweep fails
	step := func(until func() bool) {
		t.Helper()
		for i := 0; !until(); i++ {
			if i > 100 || next.Sub(now) > holdRetry {
				t.Fatalf("held %v, next step in %v: the sweep is not owed any more", w.held, next.Sub(now))
			}
			now = next
			next = m.Step(context.Background(), now)
		}
	}
	step(func() bool { return w.releaseFails == 0 }) // and fails once more
	if !w.held || !strings.HasPrefix(m.View(now).Problem, holdProblem) {
		t.Fatalf("held %v, problem %q", w.held, m.View(now).Problem)
	}
	step(func() bool { return !w.held })
	if p := m.View(now).Problem; p != "" {
		t.Fatalf("problem %q after the router answered", p)
	}
}

// #2: a router that does not take the change (an Apply holds it) is no dead carrier: no quarantine, no
// alert, no move; the change goes through once the router takes it.
func TestBusyRouterIsNotAFailure(t *testing.T) {
	r := newRig(t, true)
	r.w.carries["ru1"] = false
	r.run(3 * time.Minute) // on nl
	r.events = nil
	r.w.carries["ru1"] = true
	r.m.quarantine["ru1"] = r.now // its quarantine is over: only the busy router stands in the way
	r.w.busy = true
	r.m.RetryNow()
	r.next = r.now
	r.run(10 * time.Minute)
	v := r.view()
	if len(r.events) != 0 || v.Active != "nl" || r.pathState("ru1") == PathQuarantine || v.Problem == "" {
		t.Fatalf("busy retry: events %s view %+v", r.kinds(), v)
	}
	// A real failure while busy: no "down", every candidate is sent again until one is taken.
	r.w.carries["nl"] = false
	r.run(10 * time.Minute)
	if strings.Contains(r.kinds(), "down") {
		t.Fatalf("busy router declared down: %s", r.kinds())
	}
	r.w.busy = false
	r.run(2 * time.Minute)
	if v := r.view(); v.Active != "ru1" || v.Problem != "" {
		t.Fatalf("after busy: %+v (%s)", v, r.kinds())
	}
}

// #3: on direct, every live carrier is tried, not only Paths[0]; a kill switch takes it off direct at
// once, and with nothing alive it is parked off the ISP.
func TestLeaveDirectTriesAllLivePaths(t *testing.T) {
	r := newRigOn(t, true, Direct, nil)
	delete(r.w.up, "ru1")
	r.w.carries["ru1"] = false
	r.run(2 * time.Minute)
	if v := r.view(); v.Active != "nl" {
		t.Fatalf("active %s cmds %v", v.Active, r.w.cmds)
	}
}

func TestKillSwitchOnDirect(t *testing.T) {
	r := newRigOn(t, true, Direct, func(c *Config) { c.DirectBlocked = true })
	r.run(2 * time.Minute)
	if r.view().Active != "ru1" {
		t.Fatalf("kill switch left it on direct: %v", r.w.cmds)
	}
	// Switched on while it rides direct (direct allowed before): it leaves at the next step.
	r = newRigOn(t, true, Direct, nil)
	for _, p := range []string{"ru1", "ru2", "nl"} {
		delete(r.w.up, p)
		r.w.carries[p] = false
	}
	r.run(time.Minute)
	if r.view().Active != Direct {
		t.Fatalf("no live path: should stay on direct, got %s", r.view().Active)
	}
	cfg := r.m.cfg
	cfg.DirectBlocked = true
	r.m.SetConfig(cfg)
	r.run(time.Minute)
	if r.w.current == Direct || r.view().State != "down" {
		t.Fatalf("kill switch: still on the ISP (%s, %v)", r.w.current, r.w.cmds)
	}
}

// #4: a new Paths[0] is gone back to without waiting for a failure.
func TestReorderReturnsToNewFirst(t *testing.T) {
	r := newRig(t, true)
	r.run(time.Minute)
	cfg := r.m.cfg
	cfg.Paths = []Path{{"nl", "NL-AWG"}, {"ru1", "RU 1"}, {"ru2", "RU 2"}}
	r.m.SetConfig(cfg)
	r.run(2 * time.Minute)
	if v := r.view(); v.Active != "nl" || v.State != "ok" {
		t.Fatalf("view %+v cmds %v", v, r.w.cmds)
	}
}

// #5: a Paths[0] that answers ICMP but never carries the tunnel: not retried during its quarantine,
// backed off after each failure, and told once.
func TestRetryBackoffAndQuarantine(t *testing.T) {
	r := newRig(t, true)
	r.w.carries["ru1"] = false
	r.run(3 * time.Minute) // on nl, ru1 quarantined, still answers ICMP (up)
	r.run(6 * time.Hour)
	tries := 0
	for _, c := range r.w.cmds {
		if c == "via ru1" {
			tries++
		}
	}
	// Plain 30-min retries would be ~12; backed off (30, 60, 120, 120...) it is ~4.
	if tries < 2 || tries > 5 {
		t.Fatalf("%d retries in 6 h: %v", tries, r.w.cmds)
	}
	if n := strings.Count(r.kinds(), "fail:"); n != 1 {
		t.Fatalf("fail told %d times: %s", n, r.kinds())
	}
	// The retry is never before the quarantine ends.
	r.w.carries["ru1"] = true
	r.m.quarantine["ru1"] = r.now.Add(time.Hour)
	r.m.retryAt = r.now
	r.next = r.now
	n := len(r.w.cmds)
	r.run(50 * time.Minute)
	if len(r.w.cmds) != n {
		t.Fatalf("retried a quarantined path: %v", r.w.cmds[n:])
	}
}

// #6: while down, a path that comes back (not quarantined) is taken within a couple of minutes.
func TestDownRechecksPaths(t *testing.T) {
	r := newRig(t, false)
	for _, p := range []string{"ru1", "ru2", "nl"} {
		r.w.carries[p] = false
	}
	delete(r.w.up, "ru2") // dead at the search: not tried, so not quarantined
	r.run(6 * time.Minute)
	if r.view().State != "down" {
		t.Fatalf("not down: %s", r.kinds())
	}
	r.w.up["ru2"], r.w.carries["ru2"] = 70, true
	r.run(150 * time.Second)
	if v := r.view(); v.Active != "ru2" {
		t.Fatalf("not back within 2.5 min: %+v", v)
	}
}

// #7: the host route is realigned to the carrier when it drifted.
func TestRouteRealigned(t *testing.T) {
	r := newRig(t, true)
	r.w.route = "nl" // someone moved the route only
	r.run(time.Minute)
	if r.w.route != "ru1" || !slices.Equal(r.w.aligns, []string{"ru1"}) {
		t.Fatalf("route %s aligns %v", r.w.route, r.w.aligns)
	}
}

// hsWorld is a world whose tunnel handshakes only through a carrier that carries it.
type hsWorld struct {
	*world
	now  *time.Time
	last time.Time
}

func (h hsWorld) LastHandshake(context.Context) (time.Time, bool) {
	if h.carries[h.current] {
		return *h.now, true
	}
	return h.last, true
}

// A candidate whose handshake does not move within 12 s is given up 25 s after the switch, not 40;
// one that answers is taken at the first check.
func TestVerifyShortWithoutHandshake(t *testing.T) {
	took := func(handshake bool) int {
		r := newRig(t, true)
		r.w.carries["ru1"], r.w.carries["nl"] = false, false
		if handshake {
			var env Env = hsWorld{world: r.w, now: &r.now, last: t0}
			r.m = NewMachine(r.m.cfg, Timing{}, env, r.w)
			r.m.OnEvent = func(e Event) { r.events = append(r.events, e) }
			r.next = r.m.Step(context.Background(), r.now)
		}
		r.run(4 * time.Minute)
		if r.view().Active != "ru2" || len(r.events) == 0 {
			t.Fatalf("handshake=%v: %s %v", handshake, r.kinds(), r.w.cmds)
		}
		return r.events[0].TookS
	}
	slow, fast := took(false), took(true)
	if slow-fast < 12 || slow-fast > 18 {
		t.Fatalf("without handshake check %d s, with %d s: want about 15 s saved", slow, fast)
	}
}

// A search that ran out left the tunnel set to the direct path and down. A kill switch turned on
// then takes it off the direct path at once, not at the next full search minutes later.
func TestKillSwitchOnWhileDownOnDirect(t *testing.T) {
	r := newRig(t, true)
	for _, p := range []string{"ru1", "ru2", "nl", Direct} {
		delete(r.w.up, p)
		r.w.carries[p] = false
	}
	r.run(3 * time.Minute)
	if r.view().State != "down" || r.w.current != Direct {
		t.Fatalf("setup: want down on direct, got %s on %q (%v)", r.view().State, r.w.current, r.w.cmds)
	}
	cfg := r.m.cfg
	cfg.DirectBlocked = true
	r.m.SetConfig(cfg)
	r.next = r.m.Step(context.Background(), r.now)
	if r.w.current == Direct {
		t.Fatalf("kill switch on while down: still set to the ISP (%v)", r.w.cmds)
	}
}

// The direct path is closed (a kill switch) while a retry from it is being proven: a failed retry
// does not go back to it.
func TestRetryFromDirectDoesNotRevertBehindKillSwitch(t *testing.T) {
	r := newRigOn(t, true, Direct, nil)
	for _, p := range []string{"ru1", "ru2", "nl"} {
		r.w.carries[p] = false // the paths answer a ping and carry nothing
	}
	r.m.pending = nil
	v := &verify{target: "ru1", mode: modeRetry, prev: Direct, origin: Direct, started: r.now}
	r.m.begin(context.Background(), r.now, v)
	cfg := r.m.cfg
	cfg.DirectBlocked = true
	r.m.SetConfig(cfg)
	n := len(r.w.cmds)
	r.next = r.m.Step(context.Background(), r.now)
	r.run(10 * time.Minute)
	if slices.Contains(r.w.cmds[n:], "direct") || r.w.current == Direct {
		t.Fatalf("reverted to the ISP behind a kill switch: %v", r.w.cmds[n:])
	}
}

// A retry whose change the router never takes is not sent every minute forever: after the first
// refusal the tries back off like failed retries.
func TestRefusedRetryBacksOff(t *testing.T) {
	r := newRig(t, true)
	r.w.carries["ru1"] = false
	r.run(3 * time.Minute) // on nl
	r.w.carries["ru1"] = true
	r.m.quarantine["ru1"] = r.now
	r.w.refuse = map[string]bool{"ru1": true}
	n := len(r.w.cmds)
	r.run(4 * time.Hour)
	tries := 0
	for _, c := range r.w.cmds[n:] {
		if c == "via ru1" {
			tries++
		}
	}
	if tries < 2 || tries > 6 {
		t.Fatalf("refused retry sent %d times in 4 h, want a handful: %v", tries, r.w.cmds[n:])
	}
	if v := r.view(); v.Active != "nl" || v.Problem == "" {
		t.Fatalf("view %+v", v)
	}
	// Taken at last: the count starts over.
	r.w.refuse = nil
	r.run(5 * time.Hour)
	if v := r.view(); v.Active != "ru1" || r.m.retryRefused != 0 {
		t.Fatalf("after the router takes it: %+v refused %d", v, r.m.retryRefused)
	}
}
