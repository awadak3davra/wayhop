package health

import "testing"

// C4-05: an exit that never ran is not "an exit that went down". The line also fed the Telegram exit
// alerts, so a connection added a moment ago alerted as an outage.
func TestEvents_NeverUpIsNotDown(t *testing.T) {
	m := newTestMonitor()
	m.demo = true
	m.record("new", "Test RU", "endpoint", Down, 0, 1000)
	if ev := m.Events(0); len(ev) != 0 {
		t.Fatalf("a first reading of down is not an outage, got %+v", ev)
	}
	// Coming up after that first down reading is its first time up, not a recovery either.
	m.record("new", "Test RU", "endpoint", Alive, 30, 2000)
	if ev := m.Events(0); len(ev) != 0 {
		t.Fatalf("the first time up is not \"came back\", got %+v", ev)
	}
	// From now on it was up: the next outage is real.
	m.record("new", "Test RU", "endpoint", Down, 0, 3000)
	if ev := m.Events(0); len(ev) != 1 || ev[0].Kind != EventDown {
		t.Fatalf("an outage after a working period must be logged, got %+v", ev)
	}
}

// eventKindFor names only the crossings that matter.
func TestEventKindFor_DownOnlyFromAlive(t *testing.T) {
	cases := []struct {
		from, to State
		want     string
	}{
		{Unknown, Down, ""},
		{Alive, Down, EventDown},
		{Down, Alive, EventUp},
		{Unknown, Alive, ""},
		{Down, Down, ""},
	}
	for _, c := range cases {
		if got := eventKindFor(c.from, c.to); got != c.want {
			t.Errorf("eventKindFor(%s, %s) = %q, want %q", c.from, c.to, got, c.want)
		}
	}
}

// The demo keeps its one "down" connection: a newly added connection does not take the outage over
// (which logged the previous one as "came back").
func TestDemoDown_StaysOnTheSameEndpoint(t *testing.T) {
	m := newTestMonitor()
	m.demoDown = "b"
	tgs := []target{{id: "a", kind: "endpoint"}, {id: "b", kind: "endpoint"}, {id: "c", kind: "endpoint"}}
	pickDemoDown(m, tgs)
	if m.demoDown != "b" {
		t.Fatalf("demo down moved to %q", m.demoDown)
	}
	pickDemoDown(m, tgs[:1])
	if m.demoDown != "" {
		t.Fatalf("one endpoint left: none is shown down, got %q", m.demoDown)
	}
	pickDemoDown(m, tgs)
	if m.demoDown != "c" {
		t.Fatalf("with the old one gone, the last endpoint is chosen; got %q", m.demoDown)
	}
}

// A connection configured before the daemon started and down at boot is an outage (a tunnel that did
// not come back after a power cut), and its recovery is told too.
func TestEvents_DownAtStartIsAnOutage(t *testing.T) {
	m := newTestMonitor()
	m.demo = true
	m.startedAt = 1000
	m.record("ca", "CA", "endpoint", Down, 0, 2000)
	if ev := m.Events(0); len(ev) != 1 || ev[0].Kind != EventDown {
		t.Fatalf("down at boot must be logged, got %+v", ev)
	}
	m.record("ca", "CA", "endpoint", Alive, 30, 3000)
	if ev := m.Events(0); len(ev) != 2 || ev[0].Kind != EventUp {
		t.Fatalf("its recovery must be logged, got %+v", ev)
	}
	// One added ten minutes after the start keeps the quiet first reading.
	m.record("new", "Test RU", "endpoint", Down, 0, 1000+10*60*1000)
	if ev := m.Events(0); len(ev) != 2 {
		t.Fatalf("a connection added later is not an outage on its first reading, got %+v", ev)
	}
}
