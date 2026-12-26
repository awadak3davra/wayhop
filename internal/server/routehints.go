package server

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/netdiag"
	"wayhop/internal/routehint"
)

// Hints for sites that do not open directly (plan stage 3.1). Direct web connections that hang are
// counted from the kernel's connection table (routehint.Tracker) and named by what WayHop's own
// resolver answered for their address (routehint.Names, fed by the native resolver's OnAnswer). A
// named candidate is checked by opening it directly and through an exit, at most routeHintProbesPerHour
// times an hour; the Routing page shows the ones that fail directly and open through the exit and
// offers to add them to a list, which takes a click and an Apply. Nothing is written to flash but the
// operator's own choices (set aside, off), and nothing is added by itself.

const (
	routeHintTick          = 15 * time.Second
	routeHintProbesPerHour = 6
	routeHintRecheck       = 6 * time.Hour // a checked site is not checked again before this
)

// routeHintCheck is what one check of a candidate found.
type routeHintCheck struct {
	At       time.Time
	Direct   netdiag.Reach
	Via      netdiag.Reach
	ExitName string
}

type routeHintState struct {
	once    sync.Once
	names   *routehint.Names
	tracker *routehint.Tracker
	off     atomic.Bool

	mu      sync.Mutex
	checks  map[string]routeHintCheck // by hint key: the name, or the address of an unnamed one
	probes  []time.Time               // checks in the last hour, oldest first
	running map[string]bool
	// probe is probeExit; tests give their own.
	probe func(ctx context.Context, target, tag string) netdiag.Reach
}

func (s *Server) hints() *routeHintState {
	h := &s.routeHints
	h.once.Do(func() {
		h.names, h.tracker = routehint.NewNames(), routehint.NewTracker()
		h.checks, h.running = map[string]routeHintCheck{}, map[string]bool{}
	})
	return h
}

// noteRouteHintAnswer is the native resolver's OnAnswer.
func (s *Server) noteRouteHintAnswer(name string, addrs []netip.Addr) {
	h := s.hints()
	if h.off.Load() {
		return
	}
	h.names.Note(name, addrs, time.Now())
}

func routeHintsOff(c config.Config) bool { return c.Demo || (c.RouteHints != nil && c.RouteHints.Off) }

// RouteHintLoop reads the connection table every routeHintTick and checks one candidate when the
// hour's budget allows.
func (s *Server) RouteHintLoop(ctx context.Context) {
	t := time.NewTicker(routeHintTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cfg := s.config()
		h := s.hints()
		h.off.Store(routeHintsOff(cfg))
		if h.off.Load() {
			continue
		}
		f, err := os.Open("/proc/net/nf_conntrack")
		if err != nil {
			continue
		}
		flows := routeHintFlowsFrom(f)
		f.Close()
		now := time.Now()
		h.tracker.Observe(now, flows, routeHintPublic)
		if next := s.nextRouteHintToCheck(cfg, now); next != "" {
			cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			_, _ = s.checkRouteHint(cctx, next)
			cancel()
		}
	}
}

// routeHintFlows turns the connection table into the tracker's flows.
func routeHintFlows(table string) []routehint.Flow {
	return routeHintFlowsFrom(strings.NewReader(table))
}

// routeHintFlowsFrom reads the table line by line and parses only the lines the tracker can use, TCP
// to port 80 or 443: it runs every routeHintTick with hints on by default, and reading the whole of a
// 16k-entry table into memory and splitting every line cost some 20 MB of allocations a pass.
func routeHintFlowsFrom(r io.Reader) []routehint.Flow {
	var out []routehint.Flow
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, " tcp ") || (!strings.Contains(line, "dport=443 ") && !strings.Contains(line, "dport=80 ")) {
			continue
		}
		parseConntrackInto(line, func(c Conn) { out = appendRouteHintFlow(out, c) })
	}
	return out
}

// appendRouteHintFlow adds c to out when it is a flow the tracker looks at. A flow whose reply comes
// from somewhere other than where it was sent was redirected (to sing-box, or to the router itself):
// it carries mark 0 like a direct flow, but never went direct.
func appendRouteHintFlow(out []routehint.Flow, c Conn) []routehint.Flow {
	if c.ReplySrc != "" && c.ReplySrc != c.Dst {
		return out
	}
	dst, err := netip.ParseAddr(c.Dst)
	if err != nil {
		return out
	}
	return append(out, routehint.Flow{Key: c.Proto + " " + c.Src + " " + strconv.Itoa(c.Sport) + " " + c.Dst + " " + strconv.Itoa(c.Dport),
		Dst: dst, Dport: c.Dport, TCP: c.Proto == "tcp", State: c.State, Up: c.UpBytes, Down: c.DownBytes, Mark: c.Mark})
}

// routeHintPublic keeps the internet's addresses: not the LAN's, the router's own or a tunnel's.
func routeHintPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	// 100.64.0.0/10, the carrier-grade NAT range, is a provider's own network, not a site.
	return !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// routeHintView is one hint as the panel shows it.
type routeHintView struct {
	Key      string   `json:"key"`
	Name     string   `json:"name,omitempty"`
	Addrs    []string `json:"addrs"`
	Hung     int      `json:"hung"`
	State    string   `json:"state"` // "unchecked", "blocked" (fails directly, opens through the exit), "opens" (opens directly), "fails" (neither)
	Checked  int64    `json:"checked_unix,omitempty"`
	ExitName string   `json:"exit_name,omitempty"`
	DirectMs int      `json:"direct_ms,omitempty"`
	ViaMs    int      `json:"via_ms,omitempty"`
}

// routeHintViews are the current candidates, less what the operator set aside and what a rule or a
// list already names (it is routed, or deliberately left direct).
func (s *Server) routeHintViews(cfg config.Config, now time.Time) []routeHintView {
	h := s.hints()
	var ignore []string
	if cfg.RouteHints != nil {
		ignore = cfg.RouteHints.Ignore
	}
	prof := s.store.Profile()
	out := []routeHintView{}
	for _, c := range h.tracker.Candidates(now, h.names) {
		v := routeHintView{Name: c.Name, Hung: c.Hung, State: "unchecked"}
		for _, a := range c.Addrs {
			v.Addrs = append(v.Addrs, a.String())
		}
		v.Key = c.Name
		if v.Key == "" {
			v.Key = v.Addrs[0]
		}
		if slices.Contains(ignore, v.Key) {
			continue
		}
		if cands, _ := traceCandidates(c.Name, v.Addrs, &prof, nil); len(cands) > 0 {
			continue
		}
		h.mu.Lock()
		chk, ok := h.checks[v.Key]
		h.mu.Unlock()
		if ok {
			v.Checked, v.ExitName = chk.At.Unix(), chk.ExitName
			v.DirectMs, v.ViaMs = max(chk.Direct.LatencyMs, 0), max(chk.Via.LatencyMs, 0)
			switch {
			case chk.Direct.Reachable:
				v.State = "opens"
			case chk.Via.Reachable:
				v.State = "blocked"
			default:
				v.State = "fails"
			}
		}
		out = append(out, v)
	}
	return out
}

// nextRouteHintToCheck is the named candidate the loop checks next: the most hung one not checked
// lately, when the hour's budget has room. Unnamed ones wait for a click: an address alone says
// little about which site to open.
func (s *Server) nextRouteHintToCheck(cfg config.Config, now time.Time) string {
	h := s.hints()
	if s.routeHintProbesLeft(now) == 0 {
		return ""
	}
	for _, v := range s.routeHintViews(cfg, now) {
		if v.Name != "" && (v.Checked == 0 || now.Sub(time.Unix(v.Checked, 0)) > routeHintRecheck) {
			h.mu.Lock()
			busy := h.running[v.Key]
			h.mu.Unlock()
			if !busy {
				return v.Key
			}
		}
	}
	return ""
}

func (s *Server) routeHintProbesLeft(now time.Time) int {
	h := s.hints()
	h.mu.Lock()
	defer h.mu.Unlock()
	i := 0
	for i < len(h.probes) && now.Sub(h.probes[i]) > time.Hour {
		i++
	}
	h.probes = h.probes[i:]
	return max(routeHintProbesPerHour-len(h.probes), 0)
}

// routeHintExit is the exit a hint is checked through: the default route's when it goes through one,
// otherwise the first group, otherwise the first enabled connection. "" when there is none.
func routeHintExit(p *model.Profile) (tag, name string) {
	for _, r := range p.Rules {
		if r.Default && !r.Disabled && r.Outbound != "" && r.Outbound != model.OutboundDirect && r.Outbound != model.OutboundBlock {
			return r.Outbound, outboundName(p, r.Outbound)
		}
	}
	if len(p.Groups) > 0 {
		return p.Groups[0].ID, nameOrID(p.Groups[0].Name, p.Groups[0].ID)
	}
	for _, e := range p.Endpoints {
		if e.Enabled {
			return e.ID, nameOrID(e.Name, e.ID)
		}
	}
	return "", ""
}

func outboundName(p *model.Profile, tag string) string {
	if g := p.GroupByID(tag); g != nil {
		return nameOrID(g.Name, g.ID)
	}
	if e := p.EndpointByID(tag); e != nil {
		return nameOrID(e.Name, e.ID)
	}
	return tag
}

var (
	errRouteHintBudget = errors.New("the hour's checks are used up; the next one frees up within the hour")
	errRouteHintNoExit = errors.New("there is no exit to check it through: add a connection first")
	errRouteHintBusy   = errors.New("this one is being checked already")
)

// checkRouteHint opens key directly and through the hint exit and keeps what it found.
func (s *Server) checkRouteHint(ctx context.Context, key string) (routeHintCheck, error) {
	h := s.hints()
	now := time.Now()
	if s.routeHintProbesLeft(now) == 0 {
		return routeHintCheck{}, errRouteHintBudget
	}
	prof := s.store.Profile()
	tag, exitName := routeHintExit(&prof)
	if tag == "" {
		return routeHintCheck{}, errRouteHintNoExit
	}
	h.mu.Lock()
	if h.running[key] {
		h.mu.Unlock()
		return routeHintCheck{}, errRouteHintBusy
	}
	h.running[key] = true
	h.probes = append(h.probes, now)
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.running, key)
		h.mu.Unlock()
	}()
	target := "https://" + key + "/"
	if a, err := netip.ParseAddr(key); err == nil {
		target = "https://" + netip.AddrPortFrom(a, 443).String() + "/"
	}
	chk := routeHintCheck{At: now, ExitName: exitName}
	probe := s.probeExit
	if h.probe != nil {
		probe = h.probe
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); chk.Direct = probe(ctx, target, model.OutboundDirect) }()
	go func() { defer wg.Done(); chk.Via = probe(ctx, target, tag) }()
	wg.Wait()
	h.mu.Lock()
	h.checks[key] = chk
	if len(h.checks) > routehint.MaxAddrs { // drop the oldest; the candidates are bounded the same way
		var oldest string
		for k, c := range h.checks {
			if oldest == "" || c.At.Before(h.checks[oldest].At) {
				oldest = k
			}
		}
		delete(h.checks, oldest)
	}
	h.mu.Unlock()
	return chk, nil
}

// handleRouteHints (GET /api/routehints) lists the hints.
func (s *Server) handleRouteHints(w http.ResponseWriter, r *http.Request) {
	cfg := s.config()
	now := time.Now()
	if cfg.Demo {
		demo := demoRouteHints()
		prof := s.store.Profile()
		var ignored []string
		if cfg.RouteHints != nil {
			ignored = cfg.RouteHints.Ignore
		}
		// The demo's own checks (handleRouteHintCheck) and set-asides show, so its buttons visibly work.
		h := s.hints()
		h.mu.Lock()
		checked := make(map[string]time.Time, len(h.checks))
		for k, c := range h.checks {
			checked[k] = c.At
		}
		h.mu.Unlock()
		kept := []routeHintView{}
		for _, v := range demo["hints"].([]routeHintView) {
			if slices.Contains(ignored, v.Key) {
				continue
			}
			if at, ok := checked[v.Key]; ok {
				v.State, v.Checked, v.ExitName, v.ViaMs = "blocked", at.Unix(), "Auto (fastest)", 150
			}
			if cands, _ := traceCandidates(v.Name, v.Addrs, &prof, nil); len(cands) == 0 {
				kept = append(kept, v)
			}
		}
		demo["hints"] = kept
		demo["checks_left"] = max(0, 4-len(checked))
		writeJSON(w, http.StatusOK, demo)
		return
	}
	off := cfg.RouteHints != nil && cfg.RouteHints.Off
	prof := s.store.Profile()
	_, exitName := routeHintExit(&prof)
	s.nativeResolver.mu.Lock()
	named := s.nativeResolver.srv != nil
	s.nativeResolver.mu.Unlock()
	hints := []routeHintView{}
	if !off {
		hints = s.routeHintViews(cfg, now)
	}
	writeJSON(w, http.StatusOK, map[string]any{"off": off, "named": named, "names": s.hints().names.Len(),
		"exit_name": exitName, "checks_left": s.routeHintProbesLeft(now), "hints": hints})
}

func demoRouteHints() map[string]any {
	return map[string]any{"off": false, "named": true, "names": 812, "exit_name": "Auto (fastest)", "checks_left": 4,
		"hints": []routeHintView{
			{Key: "media.example.com", Name: "media.example.com", Addrs: []string{"203.0.113.40", "203.0.113.41"}, Hung: 9,
				State: "blocked", Checked: time.Now().Add(-12 * time.Minute).Unix(), ExitName: "Auto (fastest)", ViaMs: 184},
			{Key: "files.example.net", Name: "files.example.net", Addrs: []string{"198.51.100.77"}, Hung: 4, State: "unchecked"},
			{Key: "192.0.2.15", Addrs: []string{"192.0.2.15"}, Hung: 3, State: "unchecked"},
		}}
}

type routeHintBody struct {
	Key  string `json:"key"`
	List string `json:"list"`
	Off  *bool  `json:"off"`
	// Restore takes Key off the set-aside list again: the Undo of "Set aside" (QA-247), which had no
	// way back short of editing config.json.
	Restore bool `json:"restore"`
}

func readRouteHintBody(w http.ResponseWriter, r *http.Request) (routeHintBody, bool) {
	var b routeHintBody
	if err := decodeJSONBody(r.Body, &b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return b, false
	}
	b.Key = strings.ToLower(strings.TrimSpace(b.Key))
	return b, true
}

// validRouteHintKey accepts a domain or an address, the two shapes a hint key has.
func validRouteHintKey(k string) bool {
	if len(k) > 253 { // the longest DNS name
		return false
	}
	if _, err := netip.ParseAddr(k); err == nil {
		return true
	}
	return k != "" && strings.Contains(k, ".") && !strings.ContainsAny(k, ":_") && validTraceDomain(k)
}

// handleRouteHintCheck (POST /api/routehints/check) checks one hint now, within the hour's budget.
func (s *Server) handleRouteHintCheck(w http.ResponseWriter, r *http.Request) {
	b, ok := readRouteHintBody(w, r)
	if !ok {
		return
	}
	if !validRouteHintKey(b.Key) {
		writeErr(w, http.StatusBadRequest, "not a site name or an address")
		return
	}
	if s.config().Demo {
		// No probe in the demo: the check is recorded as "does not open directly, opens through the
		// exit", in RAM, so the list shows it (handleRouteHints).
		h := s.hints()
		h.mu.Lock()
		if h.checks == nil {
			h.checks = map[string]routeHintCheck{}
		}
		if _, seen := h.checks[b.Key]; !seen && len(h.checks) >= 4 {
			h.mu.Unlock()
			writeErr(w, http.StatusTooManyRequests, errRouteHintBudget.Error())
			return
		}
		h.checks[b.Key] = routeHintCheck{At: time.Now(), ExitName: "Auto (fastest)"}
		h.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"direct": "blocked", "via": "ok", "exit_name": "Auto (fastest)"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	chk, err := s.checkRouteHint(ctx, b.Key)
	switch {
	case errors.Is(err, errRouteHintBudget):
		writeErr(w, http.StatusTooManyRequests, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"direct": chk.Direct, "via": chk.Via, "exit_name": chk.ExitName})
}

// handleRouteHintAdd (POST /api/routehints/add) adds a hint's site to a routing list's own entries.
// Like any list edit it takes effect with the next Apply.
func (s *Server) handleRouteHintAdd(w http.ResponseWriter, r *http.Request) {
	b, ok := readRouteHintBody(w, r)
	if !ok {
		return
	}
	if !validRouteHintKey(b.Key) {
		writeErr(w, http.StatusBadRequest, "not a site name or an address")
		return
	}
	found, added := false, false
	err := s.store.Reconcile(func(p *model.Profile) bool {
		for i := range p.RoutingLists {
			l := &p.RoutingLists[i]
			if l.ID != b.List {
				continue
			}
			found = true
			if slices.Contains(l.Manual, b.Key) {
				return false
			}
			l.Manual = append(append([]string(nil), l.Manual...), b.Key)
			added = true
			return true
		}
		return false
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no such list")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"added": added, "note": "review and Apply to activate"})
}

// handleRouteHintIgnore (POST /api/routehints/ignore) sets a hint aside for good, with restore set
// takes it back, or with off set, switches the hints off or on.
func (s *Server) handleRouteHintIgnore(w http.ResponseWriter, r *http.Request) {
	b, ok := readRouteHintBody(w, r)
	if !ok {
		return
	}
	// A key is checked whenever there is one, "off" or not: it is stored in config.json, and an
	// unchecked one let a single request write up to the 16 MB body limit there.
	if (b.Off == nil || b.Key != "") && !validRouteHintKey(b.Key) {
		writeErr(w, http.StatusBadRequest, "not a site name or an address")
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	old := s.cfg.RouteHints
	next := config.RouteHints{}
	if old != nil {
		next = config.RouteHints{Off: old.Off, Ignore: append([]string(nil), old.Ignore...)}
	}
	if b.Off != nil {
		next.Off = *b.Off
	}
	if b.Key != "" && b.Restore {
		next.Ignore = slices.DeleteFunc(next.Ignore, func(k string) bool { return k == b.Key })
	} else if b.Key != "" && !slices.Contains(next.Ignore, b.Key) {
		if len(next.Ignore) >= config.MaxRouteHintIgnore {
			writeErr(w, http.StatusBadRequest, "the set-aside list is full")
			return
		}
		next.Ignore = append(next.Ignore, b.Key)
		sort.Strings(next.Ignore)
	}
	s.cfg.RouteHints = &next
	if err := s.cfg.Save(); err != nil {
		s.cfg.RouteHints = old
		writeErr(w, http.StatusInternalServerError, "save failed: "+err.Error())
		return
	}
	s.hints().off.Store(routeHintsOff(*s.cfg))
	writeJSON(w, http.StatusOK, map[string]any{"off": next.Off, "ignored": len(next.Ignore)})
}
