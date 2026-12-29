package server

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"wayhop/internal/health"
	"wayhop/internal/model"
)

// handleHealthEndpoints returns the accumulated per-target health snapshot
// (state, latency, success rate, avg latency, reconnections, uptime).
func (s *Server) handleHealthEndpoints(w http.ResponseWriter, r *http.Request) {
	if s.monitor == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	s.firstTunnelTruth(r.Context())
	views := s.monitor.Snapshot()
	for i := range views {
		sayUnanswered(&views[i])
	}
	writeJSON(w, http.StatusOK, views)
}

// sayUnanswered words a connection that has not answered once since WayHop started and is not answering
// now: down. When none of two or more answers, the monitor holds every verdict, since that is how a lost
// uplink looks and a verdict would move traffic; with nothing to hold, the state stayed "unknown", and
// the panel of a router whose subscription had run out said "Checking…" for good, with its lists green.
func sayUnanswered(v *health.View) {
	if v.NoAnswer && v.State == string(health.Unknown) {
		v.State = string(health.Down) // its server was not asked: the handshake stays unknown
	}
}

// firstTunnelTruth asks the router once per run which adopted tunnels exist, before the first health
// answer. Until something asked (the Connections page, the panel's poll), a daemon just started
// answered from the probe alone, and a stopped OS tunnel read "Working · 115 ms" and "Exits: 1 of 3
// up" on the Dashboard of a panel opened at once. Only a profile with adopted tunnels asks.
func (s *Server) firstTunnelTruth(ctx context.Context) {
	s.tunnelTruth.Do(func() {
		eps := s.store.Profile().Endpoints
		adopted := false
		for _, e := range eps {
			adopted = adopted || e.Engine == model.EngineExternal
		}
		if !adopted {
			return
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if disc := s.discoverNative(ctx); disc.Err == nil {
			s.monitor.SetNotRunning(notRunningIDs(missingAdoptedTunnels(eps, disc, s.config().IgnoredDrift)))
		}
	})
}

// handleFailoverState returns the REAL failover state for the Failover UI: the actually-elected
// member of each group — sing-box's live pick, read from Clash `now`, NOT the client-side
// lowest-latency guess the page otherwise shows as "BEST" — plus the monitor's local-fault flag
// (every exit down at once ⇒ a likely local-uplink problem, not N independent exit failures).
// Read-only + best-effort: a missing Clash (native-only / stopped core) yields an empty elected
// map, and the UI falls back to its latency guess.
func (s *Server) handleFailoverState(w http.ResponseWriter, r *http.Request) {
	elected := map[string]string{}
	localFault := false
	if s.monitor != nil {
		localFault = s.monitor.LocalFault()
	}
	if api := s.coreOrderAPI(); api != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		if proxies, err := api.Proxies(ctx); err == nil {
			for _, g := range s.store.Profile().Groups {
				if p, ok := proxies[g.ID]; ok && p.Now != "" {
					elected[g.ID] = p.Now
				}
			}
		}
	}
	// A group whose table the kernel plane steers is on the member that table holds, whatever a running
	// core's own group of the same id reports: on a Keenetic the page said "AWG3.1_czech_republic"
	// (sing-box's urltest pick, the core running for DNS) while table 152 pointed at awg1. Unread yet
	// means unknown, not the core's answer.
	kernelElected, kernelOwned, units := s.kernelElected()
	for g := range kernelOwned {
		delete(elected, g)
		if m := kernelElected[g]; m != "" {
			elected[g] = m
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"elected": elected, "local_fault": localFault,
		// Per kernel table: candidates' last measurements, the current member since when and why, and
		// the recent switches with reasons.
		"kernel_units": units,
		// Which groups the daemon itself re-points when a member dies. Without this the Failover page
		// had to guess, and guessed the old answer: it told a native group backing routing lists that
		// it "does not switch by itself", which stopped being true when the routing-list failover owner
		// landed (listfailover.go) — observed on a router, nwg3 down to nwg5 in 15s. A
		// page that under-promises here is as wrong as one that over-promises: it sends the operator
		// looking for a manual switch the daemon has already made.
		"self_switching_groups": s.selfSwitchingGroups(),
		// Which members of those groups the KERNEL plane can route to. A group that mixes a native
		// tunnel with an engine-carried one has fewer exits than it has members, and only the daemon
		// knows which: see kernelElectableMembers.
		"kernel_members": s.kernelElectableMembers(),
		// Which connections answer the checks and carry no data (datacheck.go).
		"no_data": s.noDataMembers(),
		// Where the traffic of an exit that does not work goes meanwhile (tunnelstart.go).
		"past": s.exitsPast(units),
	})
}

// selfSwitchingGroups names the groups this daemon moves on health changes: those whose routing-list
// tables it owns and re-points, and the groups whose core selector it drives (coreorder.go).
// Empty where neither owner runs — it is the answer for THIS platform, not a
// claim about what the feature could do elsewhere.
//
// A capability, not a health reading: the tables the list failover loop can re-point
// (listFailoverTables), in the plan the router holds. Built from the loop's election, a group whose
// members were all down dropped out exactly during the outage, and the Failover card said it does
// not switch by itself while the loop stood ready to re-point it when a member came back.
func (s *Server) selfSwitchingGroups() []string {
	out := s.kernelSwitchingGroups()
	// The core's groups switch by themselves too, moved by the core-side elector (coreorder.go): until
	// it they were urltests and switched by sing-box's own measure, which asked every member of a
	// large subscription at every round and left a dead one only at the next.
	for _, g := range s.coreSwitchingGroups() {
		dup := false
		for _, k := range out {
			dup = dup || k == g
		}
		if !dup {
			out = append(out, g)
		}
	}
	return out
}

// kernelSwitchingGroups is the kernel plane's half of selfSwitchingGroups: the groups whose
// routing-list tables the list failover owner re-points.
func (s *Server) kernelSwitchingGroups() []string {
	// Same precondition as the loop itself — this must report what that loop will actually do, on any
	// platform where it runs. Routing switched off, it re-points nothing.
	if s == nil || s.store == nil || s.monitor == nil || s.config().Demo || s.routingIsOff() {
		return nil
	}
	if s.routeTables == nil && !iprouteAvailable() {
		return nil
	}
	plan, profile := s.supervisedKernelPlan()
	if plan == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, t := range listFailoverTables(plan, profile, kernelIfaceByEndpoint(profile, s.appliedKernelDevices())) {
		if !seen[t.Group.ID] {
			seen[t.Group.ID] = true
			out = append(out, t.Group.ID)
		}
	}
	return out
}

// handleFailoverEvents returns the failover log: confirmed exit outages and recoveries, plus the
// switches the proxy core actually made. See internal/health/events.go for what it can and cannot
// contain — notably it starts empty on every daemon restart, which the UI states rather than
// letting an empty list read as "nothing has ever gone wrong".
func (s *Server) handleFailoverEvents(w http.ResponseWriter, r *http.Request) {
	if s.monitor == nil {
		writeJSON(w, http.StatusOK, map[string]any{"events": []any{}, "known": false})
		return
	}
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 256 {
			limit = n
		}
	}
	events := s.monitor.Events(limit)
	// The stated window must contain everything shown. The monitor starts ticking before this server
	// is constructed, so a window beginning at server start would exclude entries it is displaying.
	since := s.startedAt.UnixMilli()
	if oldest := s.monitor.OldestEventAt(); oldest != 0 && oldest < since {
		since = oldest
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": events,
		// known=false means the log could not be read at all, which is a different answer from an
		// empty log and the page renders it differently.
		"known":    true,
		"since_ms": since,
		"total":    s.monitor.EventCount(),
		// Whether entries were left out — not whether the caller happened to ask for fewer than the
		// ring can hold, which is what comparing the limit to the capacity actually measured.
		"truncated": len(events) < s.monitor.EventCount(),
	})
}

// handleHealthHistory returns each exit's rolling probe window for the Diagnostics availability
// bands. Served on its own route rather than folded into /api/health/endpoints, which the dashboard
// polls every few seconds — the bands are read once when a page opens and do not belong on that path.
func (s *Server) handleHealthHistory(w http.ResponseWriter, r *http.Request) {
	if s.monitor == nil {
		writeJSON(w, http.StatusOK, map[string]any{"windows": []any{}, "known": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"windows": s.monitor.RecentWindows(),
		"known":   true,
	})
}

// handleHealthTest probes a single target immediately ("Test now").
func (s *Server) handleHealthTest(w http.ResponseWriter, r *http.Request) {
	if s.monitor == nil {
		writeErr(w, http.StatusServiceUnavailable, "monitor not running")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, s.monitor.ProbeOne(ctx, r.PathValue("id")))
}
