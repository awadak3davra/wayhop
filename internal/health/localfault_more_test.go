package health

import (
	"context"
	"testing"
)

// The one exit that still worked dies beside an exit that has been down for a long time. That is one
// exit failing, not the uplink: the long-dead one failing again says nothing. It counted as "every
// exit down at once", so the gate held the newly dead exit alive for as long as it stayed dead.
func TestLocalFault_AnExitAlreadyDownIsNoEvidence(t *testing.T) {
	m := &Monitor{stats: map[string]*stat{}}
	tgs := []target{{id: "a", kind: "endpoint"}, {id: "b", kind: "endpoint"}}
	now := int64(1000)
	tick := func(a, b State) {
		now += 1000
		m.applyResults(tgs, []State{a, b}, []int{10, 10}, now)
	}
	tick(Alive, Alive)
	for i := 0; i < flapThreshold; i++ {
		tick(Alive, Down)
	}
	if st := stateOf(m, "b"); st != Down {
		t.Fatalf("b = %v after %d failed probes beside a working exit, want down", st, flapThreshold)
	}
	for i := 0; i < flapThreshold+3; i++ {
		tick(Down, Down)
		if m.LocalFault() {
			t.Fatalf("tick %d: a local fault was raised for one exit failing beside one already down", i+1)
		}
	}
	if st := stateOf(m, "a"); st != Down {
		t.Fatalf("a = %v, want down: it failed %d probes in a row and nothing else changed", st, flapThreshold+3)
	}
	if mh := m.MemberHealth([]string{"a", "direct"}); mh[0].Alive || !mh[1].Alive {
		t.Fatalf("member health %+v, want the dead exit not alive so the group falls to direct", mh)
	}
}

// The uplink going away with two or more working exits is still held as a local fault on every tick
// of it, whatever number of long-dead exits stand beside them, and ends when one answers.
func TestLocalFault_HeldThroughAnOutageBesideDeadExits(t *testing.T) {
	m := &Monitor{stats: map[string]*stat{}}
	tgs := []target{{id: "dead", kind: "endpoint"}, {id: "a", kind: "endpoint"}, {id: "b", kind: "endpoint"}}
	now := int64(1000)
	tick := func(s ...State) {
		now += 1000
		m.applyResults(tgs, s, []int{0, 10, 10}, now)
	}
	for i := 0; i < flapThreshold; i++ {
		tick(Down, Alive, Alive)
	}
	for i := 0; i < 20; i++ {
		tick(Down, Down, Down)
		if !m.LocalFault() {
			t.Fatalf("outage tick %d: two working exits failing at once did not raise the local fault", i+1)
		}
		if a, b := stateOf(m, "a"), stateOf(m, "b"); a != Alive || b != Alive {
			t.Fatalf("outage tick %d: a=%v b=%v, want both held alive", i+1, a, b)
		}
	}
	tick(Down, Alive, Down)
	if m.LocalFault() {
		t.Fatal("the local fault outlived an exit that answered")
	}
}

// A test asked for by hand during a local fault says what it measured and commits nothing: recorded,
// two presses during an outage marked a working exit down, logged the event, and left it down after
// the uplink came back while the exits nobody tested were alive.
func TestProbeOne_HoldsADownResultDuringALocalFault(t *testing.T) {
	f := &manyDeadClash{}
	f.up.Store(true)
	m := NewMonitor(f.client(t), health_newStore(t, manyDeadProfile(0, 3)), nil, false)
	m.timeoutMS = 100
	askAll(m)
	ctx := context.Background()
	m.tick(ctx)
	f.up.Store(false)
	m.tick(ctx)
	m.tick(ctx)
	if !m.LocalFault() || stateOf(m, "live-0") != Alive {
		t.Fatalf("setup: local fault %v, live-0 %v", m.LocalFault(), stateOf(m, "live-0"))
	}
	events := len(m.Events(100))
	for i := 0; i < flapThreshold+1; i++ {
		if v := m.ProbeOne(ctx, "live-0"); v.State != string(Down) || v.Handshake != "failed" {
			t.Fatalf("manual test %d answered %q/%q, want what it measured: down/failed", i+1, v.State, v.Handshake)
		}
	}
	if st := stateOf(m, "live-0"); st != Alive {
		t.Fatalf("live-0 = %v after manual tests during the outage, want it held alive like the others", st)
	}
	if n := len(m.Events(100)); n != events {
		t.Fatalf("%d events were logged for manual tests during a local fault", n-events)
	}
	f.up.Store(true)
	m.tick(ctx)
	if m.LocalFault() || stateOf(m, "live-0") != Alive {
		t.Fatalf("after the uplink came back: local fault %v, live-0 %v", m.LocalFault(), stateOf(m, "live-0"))
	}
	if v := m.ProbeOne(ctx, "live-0"); v.State != string(Alive) || v.Reconnects != 0 {
		t.Fatalf("live-0 after the outage: %q with %d reconnects, want alive with none", v.State, v.Reconnects)
	}
	// With no local fault a failed manual test is recorded as before.
	f.up.Store(false)
	m.mu.Lock()
	m.localFault = false
	m.mu.Unlock()
	for i := 0; i < flapThreshold; i++ {
		m.ProbeOne(ctx, "live-1")
	}
	if st := stateOf(m, "live-1"); st != Down {
		t.Fatalf("live-1 = %v after %d failed manual tests with no local fault, want down", st, flapThreshold)
	}
}
