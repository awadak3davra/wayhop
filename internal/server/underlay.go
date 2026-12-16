package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wayhop/internal/health"
	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/underlay"
)

// underlay.go runs the carrier failover of carried tunnels (model.Carrier, internal/underlay) and
// serves it: GET /api/underlay, POST /api/underlay/{id}/select and /retry. v1 runs on KeeneticOS only,
// for native tunnels (WayHop's own WireguardN or adopted ones): the carrier is the peer's `connect via`
// plus a host route to the server, sent through the strict ndmc transport Apply uses. The loop reads
// the SAVED profile: a carrier is runtime behaviour, like a group's election, not a plane Apply builds.
// Every event goes to the health event log, so the Failover page and the Telegram bot see it.

const (
	underlayReconcileEvery = 15 * time.Second
	underlayRequestWait    = 5 * time.Second
	underlayNDMCWait       = 10 * time.Second
	underlayIptablesWait   = 5 * time.Second
	underlayStopWait       = 20 * time.Second
)

type underlayRuntime struct {
	mu   sync.Mutex
	runs map[string]*underlayRun
	// stopping holds runs that were cancelled and have not exited yet: no new run starts for the same
	// tunnel until the old one released what it held, so two never command one tunnel at once.
	stopping map[string]*underlayRun
	// diagBusy is held while a tunnel test runs: one at a time (they share the router's CPU and the
	// carriers they measure).
	diagBusy atomic.Bool
	// show replaces `ndmc -c "show interface <name>"` for every reader built here (a test seam).
	show  func(ctx context.Context, name string) (string, error)
	dedup underlay.Dedup
	demo  *underlayDemo
	// loopCtx is the loop's context once it runs; controllers started outside a tick live under it.
	loopCtx context.Context
}

type underlayRun struct {
	ctrl   *underlay.Controller
	cfg    underlay.Config
	cancel context.CancelFunc
	done   chan struct{} // closed when the controller goroutine has exited (its hold released)
}

// underlayConfigs builds one underlay.Config per enabled carried WG/AWG tunnel of the profile.
func underlayConfigs(p *model.Profile) []underlay.Config {
	var out []underlay.Config
	if p == nil {
		return nil
	}
	for i := range p.Endpoints {
		e := &p.Endpoints[i]
		if e.Carrier == nil || !e.Enabled || !e.IsWGFamily() {
			continue
		}
		cfg := underlay.Config{ID: e.ID, Name: e.Name, Direct: e.Carrier.Direct, DirectBlocked: model.EndpointKillSwitch(p, e.ID),
			Retry:      time.Duration(e.Carrier.RetryS()) * time.Second,
			Quarantine: time.Duration(e.Carrier.QuarantineS()) * time.Second,
			ExitName:   e.Name, ExitDetail: e.CarrierServer()}
		if cfg.Name == "" {
			cfg.Name = e.ID
		}
		for _, id := range e.Carrier.Paths {
			name := strings.TrimPrefix(id, model.WANPathPrefix) // a provider channel goes by its interface
			if pe := p.EndpointByID(id); pe != nil && pe.Name != "" {
				name = pe.Name
			}
			cfg.Paths = append(cfg.Paths, underlay.Path{ID: id, Name: name})
		}
		out = append(out, cfg)
	}
	return out
}

// underlayWanted is underlayConfigs narrowed to what this router runs: on KeeneticOS tunnels carried by
// other tunnels, on OpenWrt tunnels moved between provider channels (Multi-WAN, underlay_openwrt.go).
func underlayWanted(p *model.Profile, wan bool) []underlay.Config {
	var out []underlay.Config
	for _, c := range underlayConfigs(p) {
		if e := p.EndpointByID(c.ID); e != nil && e.Carrier.IsWANCarrier() == wan {
			out = append(out, c)
		}
	}
	return out
}

// wanLive: provider channels are chosen here (OpenWrt, not the demo).
func (s *Server) wanLive() bool {
	return !s.config().Demo && s.detectedPlatform() == platform.OpenWrt
}

func sameUnderlayConfig(a, b underlay.Config) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

// underlayLoop keeps one controller per carried tunnel running, in step with the saved profile.
func (s *Server) underlayLoop(ctx context.Context) {
	if s.config().Demo || (s.detectedPlatform() != platform.Keenetic && s.detectedPlatform() != platform.OpenWrt) {
		return // the demo serves in-memory tunnels; KeeneticOS carries tunnels, OpenWrt picks channels
	}
	s.underlay.mu.Lock()
	s.underlay.loopCtx = ctx
	s.underlay.mu.Unlock()
	t := time.NewTicker(underlayReconcileEvery)
	defer t.Stop()
	for {
		s.underlayReconcile(ctx)
		select {
		case <-ctx.Done():
			s.underlayStopAll()
			if s.wanLive() {
				// WayHop stopping takes its channel routes with it: left behind, they would pin each
				// tunnel's server to a channel nothing watches any more.
				sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				s.sweepWANRoutes(sctx, nil)
				cancel()
			}
			return
		case <-t.C:
		}
	}
}

func (s *Server) underlayReconcile(ctx context.Context) {
	if s.store == nil {
		return
	}
	p := s.store.Profile()
	wan := s.wanLive()
	want := map[string]underlay.Config{}
	if !wan || !mwan3Active() {
		for _, c := range underlayWanted(&p, wan) {
			want[c.ID] = c
		}
	}
	if wan {
		s.sweepWANRoutes(ctx, wanKeep(&p, want))
	}
	u := &s.underlay
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.runs == nil {
		u.runs = map[string]*underlayRun{}
	}
	if u.stopping == nil {
		u.stopping = map[string]*underlayRun{}
	}
	for id, r := range u.stopping {
		select {
		case <-r.done:
			delete(u.stopping, id)
		default:
		}
	}
	for id, r := range u.runs {
		c, ok := want[id]
		if !ok {
			r.cancel()
			delete(u.runs, id)
			u.stopping[id] = r
			continue
		}
		if !sameUnderlayConfig(r.cfg, c) {
			r.cfg = c
			r.ctrl.Update(c)
		}
	}
	for id, c := range want {
		if _, ok := u.runs[id]; ok {
			continue
		}
		if _, ok := u.stopping[id]; ok {
			continue // the previous run is still releasing; started at a later pass
		}
		var m *underlay.Machine
		if wan {
			run := s.wanRun
			if run == nil {
				run = runWANCommand
			}
			dev := &openwrtWAN{s: s, tunnel: id, run: run, ups: s.wanUplinks}
			m = underlay.NewMachine(c, underlay.Timing{}, dev, dev)
		} else {
			dev := &keeneticUnderlay{s: s, tunnel: id, showInterface: u.show}
			m = underlay.NewMachine(c, underlay.Timing{}, dev, dev)
		}
		tunnelID, tunnelName := id, c.Name
		m.OnEvent = func(e underlay.Event) { s.recordUnderlayEvent(tunnelID, tunnelName, e) }
		rctx, cancel := context.WithCancel(ctx)
		ctrl := underlay.NewController(m, nil)
		run := &underlayRun{ctrl: ctrl, cfg: c, cancel: cancel, done: make(chan struct{})}
		u.runs[id] = run
		go func() {
			defer close(run.done)
			defer func() {
				if r := recover(); r != nil {
					log.Printf("underlay %s: controller panicked: %v", tunnelID, r)
					// Forgotten, so the next reconcile starts it again.
					u.mu.Lock()
					if cur := u.runs[tunnelID]; cur != nil && cur.ctrl == ctrl {
						delete(u.runs, tunnelID)
					}
					u.mu.Unlock()
				}
			}()
			ctrl.Run(rctx)
		}()
		log.Printf("underlay: carrier failover started for %s", c.Name)
	}
}

// kickUnderlay brings the controllers in step with the profile and has each look at the router now.
// An Apply calls it: a tunnel it just created dials directly until its controller moves it onto its
// carrier, and a kill switch it turned on must reach the host routes at once.
func (s *Server) kickUnderlay() {
	u := &s.underlay
	u.mu.Lock()
	ctx := u.loopCtx
	u.mu.Unlock()
	if ctx == nil || ctx.Err() != nil {
		return // the loop is not running (demo, another platform, shutting down)
	}
	go func() {
		s.underlayReconcile(ctx)
		u.mu.Lock()
		defer u.mu.Unlock()
		for _, r := range u.runs {
			r.ctrl.CheckNow()
		}
	}()
}

// underlayStopAll stops every controller and waits (bounded) for each to release its WAN hold.
func (s *Server) underlayStopAll() {
	u := &s.underlay
	u.mu.Lock()
	var wait []*underlayRun
	for id, r := range u.runs {
		r.cancel()
		delete(u.runs, id)
		wait = append(wait, r)
	}
	for id, r := range u.stopping {
		delete(u.stopping, id)
		wait = append(wait, r)
	}
	u.mu.Unlock()
	deadline := time.After(underlayStopWait)
	for _, r := range wait {
		select {
		case <-r.done:
		case <-deadline:
			return
		}
	}
}

// recordUnderlayEvent logs one carrier event and puts it in the health event log. Kind keeps the log's
// meaning for readers that know only down/up/switch; Underlay carries the precise event. A repeat of
// the same event inside 10 minutes is logged Quiet: kept in the log, not sent by the bot.
func (s *Server) recordUnderlayEvent(tunnelID, tunnelName string, e underlay.Event) {
	he := health.Event{At: e.At.UnixMilli(), ID: "underlay:" + tunnelID, Name: tunnelName,
		From: e.FromName, To: e.ToName, Underlay: e.Kind, TookS: e.TookS}
	if e.From == underlay.Direct {
		he.From = underlay.DirectToken
	}
	if e.To == underlay.Direct {
		he.To = underlay.DirectToken
	}
	switch {
	case e.Kind == underlay.KindDown:
		he.Kind = health.EventDown
	case e.Recovered:
		he.Kind = health.EventUp
	default:
		he.Kind = health.EventSwitch
	}
	he.Quiet = s.underlay.dedup.Repeat(tunnelID, e)
	log.Printf("underlay %s: %s %s -> %s (%d s)", tunnelName, e.Kind, orDash(e.FromName), orDash(e.ToName), e.TookS)
	if s.monitor != nil {
		s.monitor.RecordUnderlay(he)
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// underlayViews is every carried tunnel's view, in profile order.
func (s *Server) underlayViews() []underlay.TunnelView {
	out := []underlay.TunnelView{}
	if s.config().Demo {
		return s.underlayDemo().views()
	}
	if s.store == nil {
		return out
	}
	p := s.store.Profile()
	u := &s.underlay
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, e := range p.Endpoints {
		if r := u.runs[e.ID]; r != nil {
			out = append(out, r.ctrl.View())
		}
	}
	return out
}

func (s *Server) underlayController(id string) *underlay.Controller {
	u := &s.underlay
	u.mu.Lock()
	defer u.mu.Unlock()
	if r := u.runs[id]; r != nil {
		return r.ctrl
	}
	return nil
}

func (s *Server) handleUnderlay(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"tunnels": s.underlayViews()})
}

func (s *Server) handleUnderlaySelect(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Path) == "" {
		writeErr(w, http.StatusBadRequest, "body must be {\"path\": \"<endpoint id>\" | \"direct\"}")
		return
	}
	var (
		v   underlay.TunnelView
		err error
		ok  bool
	)
	if s.config().Demo {
		v, ok, err = s.underlayDemo().selectPath(id, body.Path)
	} else if c := s.underlayController(id); c != nil {
		ok = true
		v, err = c.Select(body.Path, underlayRequestWait)
	}
	switch {
	case !ok:
		writeErr(w, http.StatusNotFound, fmt.Sprintf("no carried tunnel %q", id))
	case errors.Is(err, underlay.ErrPathDown):
		writeErr(w, http.StatusConflict, fmt.Sprintf("path %q is down", body.Path))
	case errors.Is(err, underlay.ErrUnknownPath):
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("%q is not a path of this tunnel", body.Path))
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusOK, v)
	}
}

func (s *Server) handleUnderlayRetry(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.config().Demo {
		v, ok := s.underlayDemo().retry(id)
		if !ok {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("no carried tunnel %q", id))
			return
		}
		writeJSON(w, http.StatusOK, v)
		return
	}
	c := s.underlayController(id)
	if c == nil {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("no carried tunnel %q", id))
		return
	}
	writeJSON(w, http.StatusOK, c.Retry(underlayRequestWait))
}
