package server

import (
	"sync"
	"time"

	"wayhop/internal/underlay"
)

// The demo's carried tunnels: one on its preferred path, one on a fallback with the preferred path
// quarantined, one on the direct path. Select and retry change them in memory, nothing else.

type underlayDemo struct {
	mu      sync.Mutex
	tunnels []underlay.TunnelView
}

func (s *Server) underlayDemo() *underlayDemo {
	u := &s.underlay
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.demo == nil {
		u.demo = newUnderlayDemo(time.Now())
	}
	return u.demo
}

func demoBeats(pattern string) []bool {
	out := make([]bool, 0, len(pattern))
	for _, c := range pattern {
		out = append(out, c == '1')
	}
	return out
}

func newUnderlayDemo(now time.Time) *underlayDemo {
	ms := func(d time.Duration) int64 { return now.Add(d).UnixMilli() }
	return &underlayDemo{tunnels: []underlay.TunnelView{
		{
			ID: "ep_ca_house", Name: "CA-house-AWG3.1", State: "ok", Active: "ep_ru1", ActiveName: "RU 1",
			Since: ms(-26 * time.Hour), TunnelMs: 151, Beats: demoBeats("11111111111111111111"),
			Paths: []underlay.PathView{
				{ID: "ep_ru1", Name: "RU 1", State: underlay.PathActive, RTTms: 68},
				{ID: "ep_ru2", Name: "RU 2", State: underlay.PathStandby, RTTms: 74},
				{ID: "ep_nl", Name: "NL-AWG", State: underlay.PathStandby, RTTms: 41},
			},
			Direct: underlay.DirectView{Allowed: true, State: "idle"},
			Exit:   underlay.ExitView{Name: "CA", Detail: "203.0.113.10"},
			History: []underlay.HistoryEntry{
				{At: ms(-26 * time.Hour), Kind: underlay.KindBack, From: "NL-AWG", To: "RU 1", TookS: 9},
				{At: ms(-27 * time.Hour), Kind: underlay.KindSwitch, From: "RU 1", To: "NL-AWG", TookS: 64},
			},
		},
		{
			ID: "ep_ax_cascade", Name: "Relay-AWG", State: "fallback", Active: "ep_nl", ActiveName: "NL-AWG",
			Since: ms(-4 * time.Minute), TunnelMs: 188, Beats: demoBeats("11111111111110001111"),
			Paths: []underlay.PathView{
				{ID: "ep_ru1", Name: "RU 1", State: underlay.PathQuarantine, Until: ms(11 * time.Minute)},
				{ID: "ep_nl", Name: "NL-AWG", State: underlay.PathActive, RTTms: 41},
				{ID: "ep_ru2", Name: "RU 2", State: underlay.PathStandby, RTTms: 74},
			},
			Direct:    underlay.DirectView{Allowed: true, State: "idle"},
			Exit:      underlay.ExitView{Name: "Relay router", Detail: "10.0.0.6"},
			NextRetry: ms(26 * time.Minute),
			History: []underlay.HistoryEntry{
				{At: ms(-4 * time.Minute), Kind: underlay.KindSwitch, From: "RU 1", To: "NL-AWG", TookS: 71},
			},
		},
		{
			ID: "ep_branch_wg", Name: "Branch-WG", State: "direct", Active: underlay.Direct, ActiveName: underlay.Direct,
			Since: ms(-38 * time.Minute), TunnelMs: 97, Beats: demoBeats("11110000001111111111"),
			Paths: []underlay.PathView{
				{ID: "ep_ru2", Name: "RU 2", State: underlay.PathFailed},
				{ID: "ep_nl", Name: "NL-AWG", State: underlay.PathDown},
			},
			Direct:    underlay.DirectView{Allowed: true, State: "active"},
			Exit:      underlay.ExitView{Name: "Branch office", Detail: "203.0.113.40"},
			NextRetry: ms(22 * time.Minute),
			History: []underlay.HistoryEntry{
				{At: ms(-38 * time.Minute), Kind: underlay.KindDirect, From: "RU 2", To: underlay.Direct, TookS: 112},
			},
		},
	}}
}

func (d *underlayDemo) views() []underlay.TunnelView {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]underlay.TunnelView, len(d.tunnels))
	for i, t := range d.tunnels {
		out[i] = demoCopy(t)
	}
	return out
}

// demoCopy is a deep copy: the handler encodes it after the lock is released.
func demoCopy(t underlay.TunnelView) underlay.TunnelView {
	t.Beats = append([]bool{}, t.Beats...)
	t.Paths = append([]underlay.PathView{}, t.Paths...)
	t.History = append([]underlay.HistoryEntry{}, t.History...)
	return t
}

func (d *underlayDemo) find(id string) *underlay.TunnelView {
	for i := range d.tunnels {
		if d.tunnels[i].ID == id {
			return &d.tunnels[i]
		}
	}
	return nil
}

// demoMove puts t on target (a path id or Direct) and recomputes its states.
func demoMove(t *underlay.TunnelView, target string, now time.Time) {
	t.Active, t.Since = target, now.UnixMilli()
	t.ActiveName = target
	for i := range t.Paths {
		p := &t.Paths[i]
		switch {
		case p.ID == target:
			p.State, p.Until = underlay.PathActive, 0
			t.ActiveName = p.Name
			if p.RTTms == 0 {
				p.RTTms = 55
			}
		case p.State == underlay.PathActive:
			p.State = underlay.PathStandby
		}
	}
	switch {
	case target == underlay.Direct:
		t.State, t.Direct.State = "direct", "active"
	case len(t.Paths) > 0 && t.Paths[0].ID == target:
		t.State, t.NextRetry = "ok", 0
	default:
		t.State = "fallback"
	}
	if target != underlay.Direct && t.Direct.State == "active" {
		t.Direct.State = "idle"
	}
	t.TunnelMs = 120
}

func demoLog(t *underlay.TunnelView, e underlay.HistoryEntry) {
	t.History = append([]underlay.HistoryEntry{e}, t.History...)
	if len(t.History) > 20 {
		t.History = t.History[:20]
	}
}

func (d *underlayDemo) selectPath(id, target string) (underlay.TunnelView, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	t := d.find(id)
	if t == nil {
		return underlay.TunnelView{}, false, nil
	}
	if target == underlay.Direct {
		if !t.Direct.Allowed || t.Direct.State == "blocked" {
			return demoCopy(*t), true, underlay.ErrPathDown
		}
	} else {
		known := false
		for _, p := range t.Paths {
			if p.ID == target {
				known = true
				if p.State == underlay.PathDown {
					return demoCopy(*t), true, underlay.ErrPathDown
				}
			}
		}
		if !known {
			return demoCopy(*t), true, underlay.ErrUnknownPath
		}
	}
	now := time.Now()
	from := t.ActiveName
	demoMove(t, target, now)
	t.Pinned, t.NextRetry = true, 0
	demoLog(t, underlay.HistoryEntry{At: now.UnixMilli(), Kind: underlay.KindManual, From: from, To: t.ActiveName})
	return demoCopy(*t), true, nil
}

func (d *underlayDemo) retry(id string) (underlay.TunnelView, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	t := d.find(id)
	if t == nil {
		return underlay.TunnelView{}, false
	}
	if len(t.Paths) == 0 || t.Active == t.Paths[0].ID {
		return demoCopy(*t), true
	}
	now := time.Now()
	from := t.ActiveName
	demoMove(t, t.Paths[0].ID, now)
	t.Pinned = false
	demoLog(t, underlay.HistoryEntry{At: now.UnixMilli(), Kind: underlay.KindBack, From: from, To: t.ActiveName, TookS: 6})
	return demoCopy(*t), true
}
