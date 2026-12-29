package health

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/clash"
	"wayhop/internal/model"
)

// spareRig is n working exits "n0".."n<n-1>" in one group "g" a rule sends traffic to, with a Clash API
// that says which member the group is on and keeps the delay tests it was asked, by exit and address.
type spareRig struct {
	mu    sync.Mutex
	asked []string
	urls  map[string]string
	dead  map[string]bool
	now   map[string]string
	m     *Monitor
	// unknown: the core has none of the exits (saved, not applied). slow: how long a dead one takes.
	unknown bool
	slow    time.Duration
}

func newSpareRig(t *testing.T, n int, mut func(p *model.Profile)) *spareRig {
	t.Helper()
	r := &spareRig{urls: map[string]string{}, dead: map[string]bool{}, now: map[string]string{"g": "n0"}}
	mux := http.NewServeMux()
	mux.HandleFunc("/proxies/", func(w http.ResponseWriter, q *http.Request) {
		id := strings.TrimSuffix(strings.TrimPrefix(q.URL.Path, "/proxies/"), "/delay")
		r.mu.Lock()
		defer r.mu.Unlock()
		r.asked = append(r.asked, id)
		r.urls[id] = q.URL.Query().Get("url")
		if r.unknown {
			http.NotFound(w, q)
			return
		}
		if r.dead[id] {
			if d := r.slow; d > 0 {
				r.mu.Unlock()
				time.Sleep(d)
				r.mu.Lock()
			}
			w.WriteHeader(http.StatusGatewayTimeout)
			_, _ = w.Write([]byte(`{"message":"Timeout"}`))
			return
		}
		_, _ = w.Write([]byte(`{"delay":50}`))
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, q *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		var rows []string
		for g, m := range r.now {
			rows = append(rows, fmt.Sprintf(`%q:{"name":%q,"type":"Selector","now":%q}`, g, g, m))
		}
		_, _ = w.Write([]byte(`{"proxies":{` + strings.Join(rows, ",") + `}}`))
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	c, err := clash.New(strings.TrimPrefix(ts.URL, "http://"), "")
	if err != nil {
		t.Fatal(err)
	}
	p := model.Profile{Groups: []model.Group{{ID: "g", Name: "G", Type: model.GroupURLTest}}}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("n%d", i)
		p.Endpoints = append(p.Endpoints, model.Endpoint{ID: id, Name: id, Protocol: model.ProtoVLESS, Server: "198.51.100.1", Port: 443, Enabled: true})
		p.Groups[0].Members = append(p.Groups[0].Members, id)
	}
	p.Rules = []model.Rule{{ID: "r", Outbound: "g", Default: true}}
	if mut != nil {
		mut(&p)
	}
	r.m = NewMonitor(c, health_newStore(t, p), nil, false)
	r.m.timeoutMS, r.m.probeHeadroom = 500, 2*time.Second
	return r
}

// tick runs one tick after moving every recorded answer back by age, and returns who was asked, sorted.
func (r *spareRig) tick(age time.Duration) []string {
	r.m.mu.Lock()
	for _, s := range r.m.stats {
		s.lastProbe -= age.Milliseconds()
	}
	r.m.mu.Unlock()
	r.mu.Lock()
	r.asked = nil
	r.mu.Unlock()
	r.m.tick(context.Background())
	r.mu.Lock()
	defer r.mu.Unlock()
	slices.Sort(r.asked)
	return slices.Clone(r.asked)
}

// settle ticks until every exit was asked once.
func (r *spareRig) settle(n int) {
	for i := 0; i < n/newPerTick+1; i++ {
		r.tick(0)
	}
}

// The exit in use is asked on every tick; the others take turns, two at a time and the oldest answer
// first, so 75 working servers cost 3 checks a tick and not 75, and each is still asked.
func TestExitsInReserveTakeTurns(t *testing.T) {
	const n = 75
	r := newSpareRig(t, n, nil)
	r.settle(n)
	if got := r.tick(10 * time.Second); !slices.Equal(got, []string{"n0"}) {
		t.Fatalf("answers ten seconds old: asked %v, want the exit in use alone", got)
	}
	seen := map[string]int{}
	ticks := (n-1)/sparePerTick + 1
	for i := 0; i < ticks; i++ {
		got := r.tick(spareEvery)
		if len(got) != 1+sparePerTick {
			t.Fatalf("tick %d asked %v, want the exit in use and %d more", i, got, sparePerTick)
		}
		for _, id := range got {
			seen[id]++
		}
	}
	if len(seen) != n || seen["n0"] != ticks {
		t.Fatalf("%d of %d exits asked in %d ticks, the one in use %d times", len(seen), n, ticks, seen["n0"])
	}
}

// A few exits in reserve are each asked again once their answer is spareEvery old, not before.
func TestFewExitsInReserve(t *testing.T) {
	r := newSpareRig(t, 3, nil)
	r.settle(3)
	if got := r.tick(spareEvery - 20*time.Second); !slices.Equal(got, []string{"n0"}) {
		t.Fatalf("asked %v before the answers were old", got)
	}
	if got := r.tick(20 * time.Second); !slices.Equal(got, []string{"n0", "n1", "n2"}) {
		t.Fatalf("asked %v with answers %v old, want all three", got, spareEvery)
	}
}

// What a rule, a list, a list's download or a resolver points at is in use, and so is the member a
// group inside a group is on. A list switched off uses nothing.
func TestExitsInUse(t *testing.T) {
	p := model.Profile{
		Groups: []model.Group{{ID: "g", Members: []string{"inner", "a"}}, {ID: "inner", Members: []string{"b", "c"}},
			{ID: "slow", Members: []string{"d"}, Test: &model.Health{FailCycles: 5}}},
		Rules: []model.Rule{{ID: "r", Outbound: "e"}},
		RoutingLists: []model.RoutingList{
			{ID: "l", Enabled: true, Outbound: "f", DownloadVia: "h", Candidates: []string{"i", "j"}},
			{ID: "off", Outbound: "k"}},
		DNS: &model.DNSSettings{Servers: []model.DNSServer{{Tag: "s", Detour: "l1"}}},
	}
	used := usedExits(&p, map[string]string{"g": "inner", "inner": "c", "slow": "d"})
	var got []string
	for id := range used {
		got = append(got, id)
	}
	slices.Sort(got)
	if want := []string{"c", "d", "e", "f", "g", "h", "i", "inner", "j", "l1", "slow"}; !slices.Equal(got, want) {
		t.Fatalf("in use %v, want %v", got, want)
	}
	if !used["c"] || used["d"] {
		t.Errorf("early repeats: c %v, d %v; a group with its own number of failed checks keeps the ordinary pace", used["c"], used["d"])
	}
	// A core that names a group inside itself does not hang the walk.
	usedExits(&p, map[string]string{"g": "inner", "inner": "g"})
}

// The exit in use fails: the next tick is due early and asks everyone, so the switch is decided on
// fresh answers. Once is enough: the one after asks only those in doubt.
func TestTheExitInUseFails(t *testing.T) {
	const n = 40
	r := newSpareRig(t, n, nil)
	r.settle(n)
	if w := r.m.afterRound(); w != r.m.interval {
		t.Fatalf("a quiet round: the next tick in %v, want %v", w, r.m.interval)
	}
	r.dead["n0"], r.dead["n7"] = true, true
	r.tick(0)
	if w := r.m.afterRound(); w != recheckAfter {
		t.Fatalf("the exit in use failed: the next tick in %v, want %v", w, recheckAfter)
	}
	if got := r.tick(0); len(got) != n {
		t.Fatalf("asked %d exits after the one in use failed, want all %d", len(got), n)
	}
	if got := r.tick(0); !slices.Equal(got, []string{"n0", "n7"}) {
		t.Fatalf("the tick after asked %v, want the two in doubt", got)
	}
	// Given up on (coldAfter failures): the ordinary pace again, however long it stays dead.
	if w := r.m.afterRound(); w != r.m.interval {
		t.Fatalf("a dead exit keeps the ticks at %v", w)
	}
	// One in reserve that fails is asked again on the next tick, at the ordinary pace.
	r.now["g"] = "n1"
	r.tick(0)
	r.dead["n9"] = true
	r.m.mu.Lock()
	r.m.stats["n9"].lastProbe = 0
	r.m.mu.Unlock()
	r.tick(0)
	if w := r.m.afterRound(); w != r.m.interval {
		t.Fatalf("an exit in reserve failed: the next tick in %v", w)
	}
	if got := r.tick(0); !slices.Contains(got, "n9") || slices.Contains(got, "n10") {
		t.Fatalf("asked %v, want n9 confirmed and the rest left alone", got)
	}
}

// Nobody answers: that is the router's own line (the local-fault gate), so there is no hurry, and every
// exit is asked on every tick, because any of them may be the one that ends it.
func TestNobodyAnswersAsksEveryone(t *testing.T) {
	const n = 12
	r := newSpareRig(t, n, nil)
	r.settle(n)
	for i := 0; i < n; i++ {
		r.dead[fmt.Sprintf("n%d", i)] = true
	}
	r.tick(0)
	for i := 0; i < 5; i++ {
		if got := r.tick(0); len(got) != n {
			t.Fatalf("tick %d of an outage asked %d of %d", i, len(got), n)
		}
	}
	if !r.m.LocalFault() || r.m.afterRound() != r.m.interval {
		t.Fatalf("local fault %v, next tick in %v", r.m.LocalFault(), r.m.afterRound())
	}
	r.dead = map[string]bool{}
	r.tick(0)
	if r.m.LocalFault() {
		t.Fatal("the fault outlived the outage")
	}
}

// A group's own check interval and address are its members', except where a connection has an address
// of its own.
func TestGroupChecksItsMembersItsWay(t *testing.T) {
	r := newSpareRig(t, 20, func(p *model.Profile) {
		p.Groups[0].Test = &model.Health{URL: "http://check.example/204", Interval: 30}
		p.Endpoints[3].Health = &model.Health{URL: "http://own.example/204"}
	})
	r.settle(20)
	if got := r.tick(20 * time.Second); len(got) != 1 {
		t.Fatalf("asked %v after 20 seconds of a 30 second interval", got)
	}
	if got := r.tick(10 * time.Second); len(got) != 20 {
		t.Fatalf("asked %d of 20 after 30 seconds: the interval the group sets holds for all of them", len(got))
	}
	usual := newSpareRig(t, 20, func(p *model.Profile) { p.Groups[0].Test = &model.Health{Interval: 60} })
	usual.settle(20)
	if got := usual.tick(time.Minute); len(got) != 1+sparePerTick {
		t.Fatalf("asked %d of 20 with the interval every dialog writes: they take turns as with none", len(got))
	}
	if r.urls["n1"] != "http://check.example/204" || r.urls["n3"] != "http://own.example/204" {
		t.Fatalf("addresses asked: %v and %v", r.urls["n1"], r.urls["n3"])
	}
}

// A new subscription is asked in shares spread over the list, so a working server after sixty dead ones
// is found by the first tick that can find it and not after a minute of timeouts.
func TestNewExitsAreAskedInSpreadShares(t *testing.T) {
	const n = 75
	r := newSpareRig(t, n, func(p *model.Profile) { p.Rules = nil })
	r.now = map[string]string{}
	first := r.tick(0)
	if len(first) != newPerTick {
		t.Fatalf("the first tick asked %d of %d", len(first), n)
	}
	if w := r.m.afterRound(); w != 0 {
		t.Fatalf("the next share in %v, want at once", w)
	}
	late := 0
	for _, id := range first {
		var i int
		_, _ = fmt.Sscanf(id, "n%d", &i)
		if i >= n/2 {
			late++
		}
	}
	if late < newPerTick/2-1 {
		t.Fatalf("the first tick asked %v: not spread over the list", first)
	}
	seen := map[string]bool{}
	for _, id := range first {
		seen[id] = true
	}
	for i := 0; i < n/newPerTick; i++ {
		for _, id := range r.tick(0) {
			seen[id] = true
		}
	}
	if len(seen) != n {
		t.Fatalf("%d of %d asked at least once", len(seen), n)
	}
	if w := r.m.afterRound(); w != r.m.interval {
		t.Fatalf("everyone asked: the next tick in %v", w)
	}
}

// Run tells what runs after a round, and comes back early while the exit in use fails.
func TestRunCallsRoundDone(t *testing.T) {
	r := newSpareRig(t, 2, nil)
	r.settle(2) // with an exit known to work a round is told once, at its end
	ctx, cancel := context.WithCancelCause(context.Background())
	rounds := 0
	r.m.SetRoundDone(func() {
		if rounds++; rounds == 3 {
			cancel(errors.New("enough"))
		}
	})
	r.m.interval = time.Millisecond
	done := make(chan struct{})
	go func() { r.m.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not end with its context")
	}
	if rounds != 3 {
		t.Fatalf("%d rounds told, want 3 and none after the end", rounds)
	}
}

// One slow answer of the exit in use, or one lucky answer of another, does not carry the group.
func TestSteadyLatency(t *testing.T) {
	for _, c := range []struct {
		got  []probeSample
		want int
	}{
		{[]probeSample{{true, 40}}, 40},
		{[]probeSample{{true, 40}, {true, 300}}, 300},
		{[]probeSample{{true, 40}, {true, 300}, {true, 50}}, 50},
		{[]probeSample{{true, 900}, {true, 40}, {false, 0}, {true, 300}, {true, 50}}, 50},
		{[]probeSample{{false, 0}}, 7},
	} {
		s := &stat{lastLatency: 7}
		for _, p := range c.got {
			s.pushSample(p)
		}
		if got := s.steadyLatency(); got != c.want {
			t.Errorf("%v: %d, want %d", c.got, got, c.want)
		}
	}
	s := &stat{}
	for i := 0; i < healthWindow+1; i++ { // the ring has gone round
		s.pushSample(probeSample{true, i})
	}
	if got := s.steadyLatency(); got != healthWindow-1 {
		t.Errorf("after the ring went round: %d, want %d", got, healthWindow-1)
	}
}

// The first share of a new subscription is dead to the last: the gate records nothing, and the next
// ticks go on to the others instead of asking the same share for ever. Nothing is said about the
// router's own line until everyone was asked.
func TestADeadFirstShareDoesNotHoldTheRest(t *testing.T) {
	const n = 75
	r := newSpareRig(t, n, nil)
	for i := 0; i < n; i++ {
		r.dead[fmt.Sprintf("n%d", i)] = true
	}
	asked := map[string]bool{}
	ticks := (n + newPerTick - 1) / newPerTick
	for i := 0; i < ticks; i++ {
		if r.m.LocalFault() {
			t.Fatalf("tick %d: a fault of the line claimed with %d of %d asked", i, len(asked), n)
		}
		got := r.tick(0)
		if len(got) > newPerTick {
			t.Fatalf("tick %d asked %d", i, len(got))
		}
		for _, id := range got {
			asked[id] = true
		}
	}
	if len(asked) != n {
		t.Fatalf("%d of %d asked in %d ticks", len(asked), n, ticks)
	}
	if !r.m.LocalFault() {
		t.Fatal("nobody answers and everyone was asked: that is the line")
	}
	// From here they are asked again in their turn, the oldest first.
	again := map[string]bool{}
	for i := 0; i < ticks; i++ {
		for _, id := range r.tick(0) {
			again[id] = true
		}
	}
	if len(again) < n-newPerTick {
		t.Fatalf("the second round asked %d of %d", len(again), n)
	}
	// One of them comes to life: found in its turn, and the dead ones of that tick are recorded.
	delete(r.dead, "n41")
	for i := 0; i < ticks && stateOf(r.m, "n41") != Alive; i++ {
		r.tick(0)
	}
	if stateOf(r.m, "n41") != Alive || r.m.LocalFault() {
		t.Fatalf("n41 is %v, local fault %v", stateOf(r.m, "n41"), r.m.LocalFault())
	}
}

// The exit in use and the two in reserve whose turn it was fail in one tick: held back, not told as a
// fault of the line, and settled by the next tick, which asks everyone.
func TestAShareThatFailsByChanceIsNotTheLine(t *testing.T) {
	const n = 30
	r := newSpareRig(t, n, nil)
	r.settle(n)
	r.dead["n0"], r.dead["n1"], r.dead["n2"] = true, true, true
	r.m.mu.Lock()
	r.m.stats["n1"].lastProbe, r.m.stats["n2"].lastProbe = 1, 1
	r.m.mu.Unlock()
	if got := r.tick(0); !slices.Equal(got, []string{"n0", "n1", "n2"}) {
		t.Fatalf("setup: asked %v", got)
	}
	if r.m.LocalFault() || !r.m.gated() || r.m.afterRound() != recheckAfter {
		t.Fatalf("fault of the line %v, held back %v, the next tick in %v", r.m.LocalFault(), r.m.gated(), r.m.afterRound())
	}
	if got := r.tick(0); len(got) != n || r.m.gated() {
		t.Fatalf("the next tick asked %d of %d, held back %v", len(got), n, r.m.gated())
	}
}

// The first exit that works is told while the rest of its tick is still waiting for dead ones, once,
// and counted once. Later ticks tell when they end.
func TestTheFirstWorkingExitIsToldAtOnce(t *testing.T) {
	const n = 12
	r := newSpareRig(t, n, nil)
	for i := 0; i < n-1; i++ {
		r.dead[fmt.Sprintf("n%d", i)] = true
	}
	r.slow = 400 * time.Millisecond
	began := time.Now()
	var told []time.Duration
	r.m.SetRoundDone(func() { told = append(told, time.Since(began)) })
	r.tick(0)
	took := time.Since(began)
	if len(told) != 1 || told[0] > took/2 {
		t.Fatalf("told at %v, the tick took %v", told, took)
	}
	r.m.mu.Lock()
	st := *r.m.stats["n11"]
	r.m.mu.Unlock()
	if st.state != Alive || st.probes != 1 || st.recentN != 1 {
		t.Fatalf("n11 is %v after %d checks, want alive after one", st.state, st.probes)
	}
	told = nil
	r.tick(0)
	if len(told) != 0 {
		t.Fatalf("told again inside a tick with an exit known to work: %v", told)
	}
}

// Connections saved and not applied yet: the core does not know them, and asking says nothing. They
// stay new, sixteen a tick, and are not asked all together once the Apply is through.
func TestExitsNotAppliedYetStayNew(t *testing.T) {
	const n = 60
	r := newSpareRig(t, n, func(p *model.Profile) { p.Rules = nil })
	r.now = map[string]string{}
	r.unknown = true
	for i := 0; i < 12; i++ {
		if got := r.tick(0); len(got) != newPerTick {
			t.Fatalf("tick %d asked %d, want %d", i, len(got), newPerTick)
		}
	}
	r.unknown = false
	if got := r.tick(0); len(got) != newPerTick {
		t.Fatalf("applied: the tick asked %d, want %d", len(got), newPerTick)
	}
}

// Connections wait for their Apply for minutes and are asked meanwhile, in vain. After it they count as
// never asked: a first share of dead ones is not the router's line, only all of them silent is.
func TestAnApplyMakesItsExitsNewAgain(t *testing.T) {
	const n = 60
	r := newSpareRig(t, n, nil)
	r.unknown = true
	r.settle(n)
	r.unknown = false
	for i := 0; i < n; i++ {
		r.dead[fmt.Sprintf("n%d", i)] = true
	}
	r.m.CheckNow()
	asked := map[string]bool{}
	for len(asked) < n {
		before := len(asked)
		for _, id := range r.tick(0) {
			asked[id] = true
		}
		if len(asked) == before {
			t.Fatalf("a tick asked nobody new, %d of %d so far", before, n)
		}
		if got, want := r.m.LocalFault(), len(asked) == n; got != want {
			t.Fatalf("%d of %d asked, all silent: fault of the line %v", len(asked), n, got)
		}
		if got, want := r.m.afterRound() == 0, len(asked) < n; got != want {
			t.Fatalf("%d of %d asked: the next share at once %v", len(asked), n, got)
		}
	}
}

// CheckNow cuts the wait short, and one call is one tick.
func TestCheckNow(t *testing.T) {
	r := newSpareRig(t, 2, nil)
	r.m.interval = time.Hour
	rounds := make(chan struct{}, 10)
	r.settle(2)
	r.m.SetRoundDone(func() { rounds <- struct{}{} })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.m.Run(ctx); close(done) }()
	next := func(what string) {
		t.Helper()
		select {
		case <-rounds:
		case <-time.After(10 * time.Second):
			t.Fatal(what)
		}
	}
	next("no first tick")
	r.m.CheckNow()
	next("CheckNow started nothing")
	select {
	case <-rounds:
		t.Fatal("a tick nobody asked for")
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	<-done
}

// Seventy dead servers beside the one in use: a tick asks few of them, and none while the exit in use
// is being asked again, so its failure is confirmed in seconds and not after rounds of timeouts.
func TestDeadServersDoNotDelayTheExitInUse(t *testing.T) {
	const n = 73
	r := newSpareRig(t, n, nil)
	for i := 3; i < n; i++ {
		r.dead[fmt.Sprintf("n%d", i)] = true
	}
	r.settle(n)
	if got := r.tick(0); len(got) > 1+sparePerTick+coldPerTick {
		t.Fatalf("a tick asks %d exits", len(got))
	}
	r.dead["n0"] = true
	for i := 0; !r.m.gated() && i < 1; i++ { // the first failure
		r.tick(0)
	}
	fails := func() int { r.m.mu.Lock(); defer r.m.mu.Unlock(); return r.m.probeFails["n0"] }
	for i := 0; i < 5 && fails() < coldAfter; i++ {
		wait := r.m.afterRound()
		got := r.tick(0)
		if wait == recheckAfter && len(got) > 3 {
			t.Fatalf("asked %v while the exit in use is asked again", got)
		}
	}
	if fails() != coldAfter {
		t.Fatalf("%d failures counted", fails())
	}
	// One of the dead ones in use is not cold for it: it is asked on every tick until it has failed three times.
	r.now["g"] = "n50"
	r.m.mu.Lock()
	r.m.probeFails["n50"] = 1
	r.m.recheck = false
	r.m.mu.Unlock()
	r.tick(0) // reads what the group is on
	if got := r.tick(0); !slices.Contains(got, "n50") {
		t.Fatalf("asked %v without the exit in use", got)
	}
}

// Every one in reserve is due and only two are asked: that those and the one in use stay silent does
// not make it the router's own line, which is what the banner on every page says.
func TestThreeSilentOnesOfManyAreNotTheLine(t *testing.T) {
	r := newSpareRig(t, 20, nil)
	r.settle(20)
	for i := 0; i < 20; i++ {
		r.dead[fmt.Sprintf("n%d", i)] = true
	}
	if got := r.tick(2 * time.Minute); len(got) != 1+sparePerTick {
		t.Fatalf("asked %v", got)
	}
	if r.m.LocalFault() || !r.m.gated() {
		t.Fatalf("fault of the line %v, held back %v", r.m.LocalFault(), r.m.gated())
	}
}
