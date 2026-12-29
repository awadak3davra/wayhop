package health

import "wayhop/internal/failover"

// MemberProbes is MemberHealth for the core's in-order groups (failover.CoreElector): besides the
// committed verdict it says whether there is one at all (Known) and the member's raw run of failed
// probes (ConsecFail), which the elector's fall hysteresis counts for the incumbent. "direct" is
// always known and alive.
func (m *Monitor) MemberProbes(ids []string) []failover.MemberProbe {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]failover.MemberProbe, 0, len(ids))
	for _, id := range ids {
		p := failover.MemberProbe{ID: id}
		if id == "direct" {
			p.Known, p.Alive = true, true
		} else if s := m.stats[id]; s != nil && (s.state == Alive || s.state == Down) {
			p.Known = true
			p.Alive = s.state == Alive
			p.LatencyMs = s.steadyLatency()
			p.ConsecFail = s.consecFail
		}
		out = append(out, p)
	}
	return out
}
