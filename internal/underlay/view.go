package underlay

import "time"

// TunnelView is one tunnel as GET /api/underlay returns it (API.md).
type TunnelView struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	State      string         `json:"state"`  // ok | fallback | direct | down
	Active     string         `json:"active"` // path id | direct | "" (nothing carries it)
	ActiveName string         `json:"active_name"`
	Since      int64          `json:"since"` // ms
	Pinned     bool           `json:"pinned"`
	TunnelMs   int            `json:"tunnel_ms"`
	Beats      []bool         `json:"beats"`
	Paths      []PathView     `json:"paths"`
	Direct     DirectView     `json:"direct"`
	Exit       ExitView       `json:"exit"`
	NextRetry  int64          `json:"next_retry"` // ms, 0 = none planned
	History    []HistoryEntry `json:"history"`
	// Problem is the last change the router did not take (busy with an Apply, refused, unreachable),
	// "" once one is taken. Not in API.md v1; additive.
	Problem string `json:"problem,omitempty"`
}

// PathView is one carrier candidate.
type PathView struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`  // active | standby | failed | quarantine | down
	RTTms int    `json:"rtt_ms"` // 0 = not measured
	Until int64  `json:"until"`  // quarantine end, ms; 0 = none
	// Reason is why the last measurement found the path unusable ("" when it answered or was not
	// measured yet). Not in API.md v1; additive.
	Reason string `json:"reason,omitempty"`
}

// DirectView is the direct path.
type DirectView struct {
	Allowed bool   `json:"allowed"`
	State   string `json:"state"` // idle | active | failed | blocked
}

// ExitView is where the tunnel leads.
type ExitView struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

// HistoryEntry is one event, newest first in TunnelView.History. From and To are display names.
type HistoryEntry struct {
	At    int64  `json:"at"`
	Kind  string `json:"kind"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
	TookS int    `json:"took_s,omitempty"`
}

// Path states.
const (
	PathActive     = "active"
	PathStandby    = "standby"
	PathFailed     = "failed"
	PathQuarantine = "quarantine"
	PathDown       = "down"
)

func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// View renders the machine at now.
func (m *Machine) View(now time.Time) TunnelView {
	c := m.cfg
	tv := TunnelView{ID: c.ID, Name: c.Name, Active: m.active, ActiveName: m.name(m.active),
		Since: ms(m.since), Pinned: m.pinned, TunnelMs: m.tunnelMs,
		Beats: append([]bool{}, m.beats...), Exit: ExitView{Name: c.ExitName, Detail: c.ExitDetail},
		Paths: []PathView{}, History: []HistoryEntry{}, Problem: m.problem}
	switch {
	case m.down || m.active == "":
		tv.State, tv.Active, tv.ActiveName = "down", "", ""
	case m.active == Direct:
		tv.State = "direct"
	case m.active == m.preferred():
		tv.State = "ok"
	default:
		tv.State = "fallback"
	}
	for _, p := range c.Paths {
		pv := PathView{ID: p.ID, Name: m.name(p.ID)}
		r := m.measured[p.ID]
		if r.Ran && r.OK {
			pv.RTTms = r.RTTms
		} else {
			pv.Reason = r.Reason
		}
		until, q := m.quarantine[p.ID]
		switch {
		case p.ID == tv.Active:
			pv.State = PathActive
		case q && now.Before(until):
			pv.State, pv.Until = PathQuarantine, until.UnixMilli()
		case m.failed[p.ID]:
			pv.State = PathFailed
		case r.Ran && !r.OK:
			pv.State = PathDown
		default:
			pv.State = PathStandby
		}
		tv.Paths = append(tv.Paths, pv)
	}
	tv.Direct = DirectView{Allowed: c.Direct}
	switch {
	case c.DirectBlocked:
		tv.Direct.State = "blocked"
	case tv.Active == Direct:
		tv.Direct.State = "active"
	case m.quarantined(Direct, now) || m.failed[Direct]:
		tv.Direct.State = "failed"
	default:
		tv.Direct.State = "idle"
	}
	if !m.pinned && tv.State != "ok" && !m.retryAt.IsZero() && !m.down {
		tv.NextRetry = m.retryAt.UnixMilli()
	}
	if m.down && !m.downRetryAt.IsZero() {
		tv.NextRetry = m.downRetryAt.UnixMilli()
	}
	for _, e := range m.history {
		tv.History = append(tv.History, HistoryEntry{At: e.At.UnixMilli(), Kind: e.Kind, From: e.FromName, To: e.ToName, TookS: e.TookS})
	}
	return tv
}
