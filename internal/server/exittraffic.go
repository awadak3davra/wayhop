package server

import (
	"math"
	"net/http"
	"strings"
	"time"

	"wayhop/internal/exithist"
	"wayhop/internal/model"
)

// Traffic history per exit (GET /api/traffic/history?id=<endpoint id>): how much a connection carried
// in the last 5 minutes, hour and day, with its average and its busiest minute. RAM only, fed by the
// same 5-second loop as the live rates: a proxy exit by its outbound tag from the core's connection
// list, a kernel tunnel by its interface counters. The history starts over when the daemon restarts,
// and the answer says from when it counts.

// exitIfaceKey is the history key of a kernel interface, kept apart from outbound tags.
func exitIfaceKey(name string) string { return "if:" + name }

// exitHistKey is the key an endpoint's traffic is counted under: its interface when it has one (the
// Dashboard reads its rate from the interface too), otherwise its outbound tag, which is its id.
func exitHistKey(e model.Endpoint) string {
	if v, ok := e.Params["interface"].(string); ok && strings.TrimSpace(v) != "" {
		return exitIfaceKey(strings.TrimSpace(v))
	}
	return e.ID
}

// observeIfaceTraffic counts each interface's bytes since the previous reading. A counter that went
// backwards (a reset or a wrapped 32-bit counter) is skipped for that interval, as in dayRing.
func (s *Server) observeIfaceTraffic(t time.Time, prev, cur []Iface) {
	if s.exitHist == nil || prev == nil {
		return
	}
	before := make(map[string]Iface, len(prev))
	for _, f := range prev {
		before[f.Name] = f
	}
	for _, f := range cur {
		p, ok := before[f.Name]
		if !ok {
			continue
		}
		var d int64
		if f.RxBytes >= p.RxBytes {
			d += f.RxBytes - p.RxBytes
		}
		if f.TxBytes >= p.TxBytes {
			d += f.TxBytes - p.TxBytes
		}
		if d > 0 {
			s.exitHist.Add(exitIfaceKey(f.Name), t, d)
		}
	}
}

func (s *Server) handleTrafficHistory(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var ep *model.Endpoint
	for _, e := range s.store.Profile().Endpoints {
		if e.ID == id {
			e := e
			ep = &e
			break
		}
	}
	if ep == nil {
		writeErr(w, http.StatusNotFound, "no connection with this id")
		return
	}
	now := time.Now()
	if s.config().Demo {
		writeJSON(w, http.StatusOK, demoExitHistory(ep.ID, now))
		return
	}
	var sum exithist.Summary
	ok := false
	if s.exitHist != nil {
		sum, ok = s.exitHist.Summary(exitHistKey(*ep), now)
	}
	if !ok {
		// Nothing counted yet: the history starts now, and every window is empty.
		sum = exithist.Summary{Since: s.startedAt.UnixMilli(), Minutes: make([]int64, 60)}
	}
	writeJSON(w, http.StatusOK, sum)
}

// demoExitHistory builds a day of history for the demo from the same curves as its live rates, so
// the figures under a connection agree with the speed on its Dashboard tile.
func demoExitHistory(id string, now time.Time) exithist.Summary {
	h := exithist.New()
	start := now.Add(-24 * time.Hour)
	for t := start; !t.After(now); t = t.Add(30 * time.Second) {
		rate, ok := demoOutboundRates(t)[id]
		if !ok {
			// The kernel tunnel and anything else: a slower day curve.
			s := float64(t.UnixMilli()-demoEpochMs) / 1000.0
			rate = 3.0e5 + 2.0e5*math.Sin(s/5400+1.1)
		}
		if rate > 0 {
			h.Add(id, t, int64(rate*30))
		}
	}
	s, _ := h.Summary(id, now)
	return s
}
