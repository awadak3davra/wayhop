package health

// One answer per connection.
//
// Two sources described an adopted tunnel: the router discovery (GET /api/vpn/discover, which knows
// whether the tunnel exists and runs) and this monitor's probes. They disagreed: the panel showed a
// red "not running on the router" beside a green 112 ms / 100% / "Ready", and "Test all" flipped the
// card between the two. The router's own report wins. A tunnel it found absent cannot carry traffic,
// so a probe that still reads alive is stale (or measured something else), and the monitor reports
// the connection down with that reason. Groups derive their health from the overridden state.
//
// The mark is the discovery's answer, so it is replaced on every discovery, and it expires: a tunnel
// that came back while nobody asked the router again must not stay down in the panel forever. The
// monitor's own state (failover input) is not touched; only what is reported changes.

// notRunningTTLms is how long one discovery's verdict stands without being confirmed.
const notRunningTTLms int64 = 5 * 60 * 1000

type notRunningMark struct {
	deleted bool  // the router's configuration no longer has the tunnel (not merely down)
	at      int64 // unix ms the discovery said so
}

// SetNotRunning replaces the set of adopted tunnels the router reports absent: id -> deleted.
// An empty or nil map clears it.
func (m *Monitor) SetNotRunning(ids map[string]bool) {
	now := nowMS()
	marks := make(map[string]notRunningMark, len(ids))
	for id, deleted := range ids {
		marks[id] = notRunningMark{deleted: deleted, at: now}
	}
	m.nrMu.Lock()
	m.notRunning = marks
	m.nrMu.Unlock()
}

// applyNotRunning overrides v when the router reported its tunnel absent within the TTL, and says
// whether it did.
func (m *Monitor) applyNotRunning(v *View, now int64) bool {
	m.nrMu.Lock()
	mark, ok := m.notRunning[v.ID]
	m.nrMu.Unlock()
	// The demo's tunnels are fixtures nobody can start, and its tick reads every exit alive: there the
	// verdict expiring turned a stopped tunnel into "answered in 117 ms" five minutes after start, while
	// the Diagnostics list still said it does not answer. On a router a real probe takes over instead.
	if !ok || (!m.demo && now-mark.at > notRunningTTLms) {
		return false
	}
	v.State = string(Down)
	v.Handshake = "unknown" // nothing was dialled: "handshake not received" would be a different fault
	v.LatencyMs, v.AvgLatencyMs = 0, 0
	v.RateUpBps, v.RateDownBps = 0, 0
	v.CauseID = causeTunnelNotRunning
	if mark.deleted {
		v.Cause = "The router no longer has this tunnel"
		v.CauseFix = "Point this connection at another tunnel (Replace tunnel), or delete it"
	} else {
		v.Cause = "The tunnel is not running on the router"
		v.CauseFix = "Start it in the router's own VPN settings, then press Check again"
	}
	return true
}
