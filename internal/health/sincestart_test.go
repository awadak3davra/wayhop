package health

import (
	"encoding/json"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// After every restart of WayHop a tunnel up for weeks read "up 1 min", as if it had just dropped.
func TestUptimeAcrossARestartSaysWhereItCountsFrom(t *testing.T) {
	const start = int64(1_000_000)
	m := &Monitor{stats: map[string]*stat{}, startedAt: start}
	view := func(now int64) View { return toView("a", m.stats["a"], now) }
	m.record("a", "A", "awg", Alive, 40, start+2_000)
	if v := view(start + 62_000); v.UptimeS != 60 || v.SinceStartS != 62 {
		t.Fatalf("up since before the start: uptime %d, since start %d", v.UptimeS, v.SinceStartS)
	}
	now := start + 100_000
	for i := 0; i < 20 && m.stats["a"].state != Down; i++ {
		now += 10_000
		m.record("a", "A", "awg", Down, 0, now)
	}
	if v := view(now + 5_000); v.State != string(Down) || v.SinceStartS != 0 {
		t.Fatalf("down: %+v", v)
	}
	for i := 0; i < 20 && m.stats["a"].state != Alive; i++ {
		now += 10_000
		m.record("a", "A", "awg", Alive, 40, now)
	}
	if v := view(now + 30_000); v.UptimeS != 30 || v.SinceStartS != 0 {
		t.Fatalf("it came back while watched: uptime %d, since start %d", v.UptimeS, v.SinceStartS)
	}
	b, _ := json.Marshal(view(now + 30_000))
	if strings.Contains(string(b), "since_start_s") {
		t.Errorf("the answer names a start that does not count: %s", b)
	}
	// Added or switched on while WayHop runs: its first reading is when it came up.
	late := start + startupWindow.Milliseconds() + 1
	m.record("b", "B", "awg", Alive, 40, late)
	if v := toView("b", m.stats["b"], late+9_000); v.UptimeS != 9 || v.SinceStartS != 0 {
		t.Fatalf("added later: uptime %d, since start %d", v.UptimeS, v.SinceStartS)
	}
}

// A group shows its member's numbers, so it says the same of them.
func TestGroupUptimeAcrossARestart(t *testing.T) {
	ep := model.Endpoint{ID: "a", Name: "A", Protocol: model.ProtoVLESS, Server: "192.0.2.4", Port: 443, Enabled: true, Params: map[string]any{"uuid": "u"}}
	m := NewMonitor(nil, health_newStore(t, model.Profile{Endpoints: []model.Endpoint{ep},
		Groups: []model.Group{{ID: "g", Name: "G", Type: model.GroupSelector, Members: []string{"a"}}}}), nil, false)
	now := nowMS()
	m.startedAt = now - 90_000
	m.record("a", "A", "endpoint", Alive, 10, now-80_000)
	for _, v := range m.Snapshot() {
		if v.UptimeS < 80 || v.UptimeS > 85 || v.SinceStartS < 90 || v.SinceStartS > 95 {
			t.Errorf("%s: uptime %d, since start %d", v.ID, v.UptimeS, v.SinceStartS)
		}
	}
}
