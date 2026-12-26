package health

import (
	"testing"

	"wayhop/internal/model"
)

func notRunningMonitor(t *testing.T) *Monitor {
	t.Helper()
	m := NewMonitor(nil, health_newStore(t, model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "nl", Name: "AmneziaWG NL", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "a.example", Port: 443, Enabled: true},
		},
		Groups: []model.Group{{ID: "g", Name: "Main", Type: "urltest", Members: []string{"nl"}}},
	}), nil, false)
	// The last probe said alive at 112 ms: the stale answer the router's report must outrank.
	m.record("nl", "AmneziaWG NL", "endpoint", Alive, 112, nowMS())
	return m
}

func viewOf(views []View, id string) (View, bool) {
	for _, v := range views {
		if v.ID == id {
			return v, true
		}
	}
	return View{}, false
}

// A tunnel the router reports absent reads down everywhere, with that reason, and its group follows.
func TestNotRunningOutranksStaleProbe(t *testing.T) {
	m := notRunningMonitor(t)
	if v, _ := viewOf(m.Snapshot(), "nl"); v.State != string(Alive) {
		t.Fatalf("precondition: probe state = %q, want alive", v.State)
	}

	m.SetNotRunning(map[string]bool{"nl": false})
	snap := m.Snapshot()
	v, ok := viewOf(snap, "nl")
	if !ok || v.State != string(Down) || v.LatencyMs != 0 || v.CauseID != causeTunnelNotRunning {
		t.Fatalf("snapshot view = %+v, want down, 0 ms, cause %q", v, causeTunnelNotRunning)
	}
	if v.Cause == "" || v.CauseFix == "" {
		t.Errorf("the reason and its fix must be stated: %+v", v)
	}
	if g, _ := viewOf(snap, "g"); g.State != string(Down) {
		t.Errorf("group of a not-running tunnel = %q, want down (derived from the same answer)", g.State)
	}
	// The single-target read (the Test button) gives the same answer: no flip between controls.
	if one := m.viewWithCause("nl"); one.State != string(Down) || one.CauseID != causeTunnelNotRunning {
		t.Errorf("viewWithCause = %+v, want the same not-running answer", one)
	}
	// The monitor's own state (failover input) is untouched.
	m.mu.Lock()
	st := m.stats["nl"].state
	m.mu.Unlock()
	if st != Alive {
		t.Errorf("internal state changed to %q; only the report may change", st)
	}
}

func TestNotRunningDeletedWordingAndClear(t *testing.T) {
	m := notRunningMonitor(t)
	m.SetNotRunning(map[string]bool{"nl": true})
	v, _ := viewOf(m.Snapshot(), "nl")
	if v.Cause != "The router no longer has this tunnel" {
		t.Errorf("deleted cause = %q", v.Cause)
	}
	// A later discovery that finds it again clears the mark.
	m.SetNotRunning(nil)
	if v, _ := viewOf(m.Snapshot(), "nl"); v.State != string(Alive) {
		t.Errorf("after the tunnel came back: %q, want alive", v.State)
	}
}

func TestNotRunningExpires(t *testing.T) {
	m := notRunningMonitor(t)
	m.SetNotRunning(map[string]bool{"nl": false})
	m.nrMu.Lock()
	mk := m.notRunning["nl"]
	mk.at -= notRunningTTLms + 1
	m.notRunning["nl"] = mk
	m.nrMu.Unlock()
	if v, _ := viewOf(m.Snapshot(), "nl"); v.State != string(Alive) {
		t.Errorf("an unconfirmed verdict older than the TTL still applied: %q", v.State)
	}
}

// The demo has no router to start a tunnel on and its tick says every exit is alive, so a verdict
// that expired flipped a stopped demo tunnel to working five minutes after start.
func TestNotRunningDoesNotExpireInTheDemo(t *testing.T) {
	m := notRunningMonitor(t)
	m.demo = true
	m.SetNotRunning(map[string]bool{"nl": false})
	m.nrMu.Lock()
	mk := m.notRunning["nl"]
	mk.at -= notRunningTTLms + 1
	m.notRunning["nl"] = mk
	m.nrMu.Unlock()
	if v, _ := viewOf(m.Snapshot(), "nl"); v.State != string(Down) || v.CauseID != causeTunnelNotRunning {
		t.Errorf("demo tunnel the router reports stopped: %q (%s), want down, not running", v.State, v.CauseID)
	}
}
