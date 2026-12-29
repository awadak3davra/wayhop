package server

import (
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/dnscheck"
	"wayhop/internal/model"
	"wayhop/internal/store"
)

// Daily switch of the default resolver to the fastest one (review cycle 4, C4B-U9).
//
// The Encrypted DNS card measures the quick list and offers "Use <fastest>" by hand. With the opt-in
// setting on (config.DNSAutoFastest, off by default) the daemon does the same once a day, narrowly:
//
//   - Candidates: only the quick list's encrypted resolvers (dnscheck.FastCatalog, DoH/DoT) with the
//     same filtering as the one in use, so a family or ad-blocking choice is never traded for speed.
//     Nothing happens when the default resolver is not itself one of the quick list (the user's own
//     resolver is theirs), and never a plain or a new resolver.
//   - Clear win: over the last measurements through the default resolver's way out (at least
//     dnsAutoMinMeasures), the winner answered every time and faster every time, its median at most
//     dnsAutoMargin of the current one's and at least dnsAutoMinGapMs lower (dnsAutoPick).
//   - Same path as the button: the change is the DNS-plane edit dnsFastUse makes, written to the
//     SAVED profile through the same compare-and-set as PUT /api/dns. It is never applied here: it waits
//     in Review & Apply, where Apply and its Safe Test protect it like any edit.
//   - Guarded: never while a Safe Test or an Apply runs, not while other DNS changes wait for Apply
//     (that includes yesterday's switch nobody applied), at most one decision and one switch a day.
//
// It also watches the default resolver in every measurement through its way out, by hand or by this
// loop: dnsAutoFailStreak failures in a row while other resolvers answered put one event in the health
// log (health.EventDNSResolverFail), once per streak.
//
// Flash: measurements and decisions stay in RAM; config.json is written only when the setting is
// toggled and when a switch is staged.

const (
	dnsAutoWindow       = 4                // measurements kept per way out
	dnsAutoMinMeasures  = 3                // a decision needs at least this many
	dnsAutoMaxAge       = 48 * time.Hour   // older measurements no longer count
	dnsAutoMeasureEvery = 6 * time.Hour    // background measurement once enough are kept
	dnsAutoMeasureFirst = time.Hour        // ...and while fewer than dnsAutoMinMeasures are
	dnsAutoRetryEvery   = 30 * time.Minute // after a measurement could not start
	dnsAutoDecideEvery  = 24 * time.Hour   // one decision a day, one switch a day
	dnsAutoMargin       = 0.8              // the winner's median at most 80% of the current one's
	dnsAutoMinGapMs     = 10               // and at least this much lower
	dnsAutoFailStreak   = 3                // failures in a row that put an event in the log
)

// Decision outcomes, as the card reads them.
const (
	dnsAutoSwitched = "switched"
	dnsAutoKept     = "kept"
	dnsAutoHeld     = "held"
)

// dnsAutoSample is one measurement through one way out: the best answer of every resolver that
// answered, by quick-list id.
type dnsAutoSample struct {
	At    time.Time
	Via   string
	Ms    map[string]int
	Proto map[string]string // the transport that answered best: doh | dot
}

// dnsAutoDecision is the last daily decision, shown on the card.
type dnsAutoDecision struct {
	At      time.Time `json:"at"`
	Outcome string    `json:"outcome"` // switched | kept | held
	From    string    `json:"from,omitempty"`
	To      string    `json:"to,omitempty"`
	FromMs  int       `json:"from_ms,omitempty"` // 0 = it did not answer
	ToMs    int       `json:"to_ms,omitempty"`
	Reason  string    `json:"reason,omitempty"`
}

// dnsAutoBox is the auto switch's RAM state. now is nil in production.
type dnsAutoBox struct {
	mu       sync.Mutex
	samples  []dnsAutoSample
	decided  time.Time // the last daily decision
	last     *dnsAutoDecision
	tried    time.Time // the last background measurement started (or tried)
	streak   int       // the default resolver's failures in a row
	streakID string    // which resolver the streak is about
	alerted  bool      // the streak was told
	now      func() time.Time
}

func (s *Server) dnsAutoNow() time.Time {
	if s.dnsAuto.now != nil {
		return s.dnsAuto.now()
	}
	return time.Now()
}

// dnsAutoDefault is the server unmatched lookups go to, by the plane's own rule (DefaultServer): the
// final tag when that server is on, else the first server that is on. Reading a switched-off server
// as the default made the daily switch measure a resolver nobody uses and replace the user's own one
// (which is theirs to keep) with a quick-list one, taking the switched-off row's way out with it.
func dnsAutoDefault(dns *model.DNSSettings) *model.DNSServer {
	return dns.DefaultServer(false)
}

// dnsAutoEntry is the quick-list resolver an encrypted server is (dnsFastInUse: same address).
func dnsAutoEntry(srv *model.DNSServer, catalog []dnscheck.FastEntry) (dnscheck.FastEntry, bool) {
	if srv == nil || srv.Server == "" {
		return dnscheck.FastEntry{}, false
	}
	switch srv.Type {
	case "https", "tls", "quic", "h3":
	default:
		return dnscheck.FastEntry{}, false
	}
	for _, e := range catalog {
		if e.IP == srv.Server {
			return e, true
		}
	}
	return dnscheck.FastEntry{}, false
}

// dnsAutoCandidates is what the switch may pick instead of cur: the quick list's encrypted resolvers
// with the same filtering, cur excluded.
func dnsAutoCandidates(catalog []dnscheck.FastEntry, cur dnscheck.FastEntry) []dnscheck.FastEntry {
	var out []dnscheck.FastEntry
	for _, e := range catalog {
		if e.ID == cur.ID || e.IP == "" || e.Filter != cur.Filter || (!e.DoT && e.DoHPath == "") {
			continue
		}
		out = append(out, e)
	}
	return out
}

// dnsAutoVia is the way out the default resolver's lookups leave through, as a measurement via id.
func dnsAutoVia(srv *model.DNSServer) string {
	if srv == nil || srv.Detour == "" {
		return model.OutboundDirect
	}
	return srv.Detour
}

// dnsAutoMedian is the median of ms, a failure counted as slower than any answer.
func dnsAutoMedian(ms []int) float64 {
	v := append([]int(nil), ms...)
	sort.Ints(v)
	n := len(v)
	if n == 0 {
		return math.Inf(1)
	}
	at := func(i int) float64 {
		if v[i] <= 0 {
			return math.Inf(1)
		}
		return float64(v[i])
	}
	if n%2 == 1 {
		return at(n / 2)
	}
	return (at(n/2-1) + at(n/2)) / 2
}

// dnsAutoPick is the margin rule over the newest dnsAutoWindow samples: a candidate wins when it
// answered in every sample, faster than current in every one (a failure of current counts as slower),
// and its median is at most dnsAutoMargin of current's and dnsAutoMinGapMs lower. The fastest winner is
// returned with both medians (curMs 0 = current did not answer at all).
func dnsAutoPick(samples []dnsAutoSample, current string, candidates []string) (winner string, curMs, winMs int, ok bool) {
	if len(samples) > dnsAutoWindow {
		samples = samples[len(samples)-dnsAutoWindow:]
	}
	if len(samples) < dnsAutoMinMeasures {
		return "", 0, 0, false
	}
	curSeries := make([]int, len(samples))
	for i, sm := range samples {
		curSeries[i] = sm.Ms[current] // 0 = no answer
	}
	curMed := dnsAutoMedian(curSeries)
	if !math.IsInf(curMed, 1) {
		curMs = int(math.Round(curMed))
	}
	best := math.Inf(1)
	for _, id := range candidates {
		series := make([]int, len(samples))
		clear := true
		for i, sm := range samples {
			ms := sm.Ms[id]
			if ms <= 0 || (curSeries[i] > 0 && ms >= curSeries[i]) {
				clear = false
				break
			}
			series[i] = ms
		}
		if !clear {
			continue
		}
		med := dnsAutoMedian(series)
		if !math.IsInf(curMed, 1) && (med > curMed*dnsAutoMargin || curMed-med < dnsAutoMinGapMs) {
			continue
		}
		if med < best {
			best, winner = med, id
		}
	}
	if winner == "" {
		return "", curMs, 0, false
	}
	return winner, curMs, int(math.Round(best)), true
}

// dnsAutoStaged is dns with to made the default the way dnsFastUse does it: one fast_<id> server
// (other fast_ servers no rule names are dropped), final pointing at it. The way out and the
// "answer this home's devices" switch stay as they are.
func dnsAutoStaged(dns *model.DNSSettings, cur *model.DNSServer, to dnscheck.FastEntry, proto string) *model.DNSSettings {
	next := *dns
	var b strings.Builder
	for _, r := range to.ID {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	tag := "fast_" + b.String()
	srv := model.DNSServer{Tag: tag, Type: "https", Server: to.IP, SNI: to.Host, Detour: cur.Detour, Enabled: true}
	if proto == "dot" || (to.DoHPath == "" && to.DoT) {
		srv.Type = "tls"
	} else {
		srv.Path = to.DoHPath
		if srv.Path == "" {
			srv.Path = "/dns-query"
		}
	}
	named := map[string]bool{}
	for _, r := range dns.Rules {
		named[r.Server] = true
	}
	next.Servers = make([]model.DNSServer, 0, len(dns.Servers)+1)
	placed := false
	for _, s := range dns.Servers {
		switch {
		case s.Tag == tag:
			next.Servers = append(next.Servers, srv)
			placed = true
		case strings.HasPrefix(s.Tag, "fast_") && !named[s.Tag]:
		default:
			next.Servers = append(next.Servers, s)
		}
	}
	if !placed {
		next.Servers = append(next.Servers, srv)
	}
	next.Enabled = true
	next.Final = tag
	return &next
}

// dnsAutoNote takes one finished measurement: kept as a sample when it went through the default
// resolver's way out, and checked for that resolver's failure streak.
func (s *Server) dnsAutoNote(via string, report *dnscheck.FastReport) {
	if s == nil || s.store == nil || report == nil || report.CertsUnreliable {
		return
	}
	prof := s.store.Profile()
	cur := dnsAutoDefault(prof.DNS)
	if cur == nil || via != dnsAutoVia(cur) {
		return
	}
	sm := dnsAutoSample{At: s.dnsAutoNow(), Via: via, Ms: map[string]int{}, Proto: map[string]string{}}
	for _, r := range report.Results {
		if r.Alive && r.Ms > 0 {
			sm.Ms[r.ID], sm.Proto[r.ID] = r.Ms, r.Best
		}
	}
	entry, known := dnsAutoEntry(cur, dnscheck.FastCatalog)
	s.dnsAuto.mu.Lock()
	keep := s.dnsAuto.samples[:0:0]
	for _, old := range s.dnsAuto.samples {
		if old.Via == via && sm.At.Sub(old.At) < dnsAutoMaxAge {
			keep = append(keep, old)
		}
	}
	keep = append(keep, sm)
	if len(keep) > dnsAutoWindow {
		keep = keep[len(keep)-dnsAutoWindow:]
	}
	s.dnsAuto.samples = keep
	alert := 0
	if known {
		_, answered := sm.Ms[entry.ID]
		others := len(sm.Ms) // when it did not answer, every answer kept is another resolver's
		if s.dnsAuto.streakID != entry.ID {
			s.dnsAuto.streakID, s.dnsAuto.streak, s.dnsAuto.alerted = entry.ID, 0, false
		}
		switch {
		case answered:
			s.dnsAuto.streak, s.dnsAuto.alerted = 0, false
		case others > 0: // the path worked: this is the resolver, not the router's connection
			s.dnsAuto.streak++
			if s.dnsAuto.streak >= dnsAutoFailStreak && !s.dnsAuto.alerted {
				s.dnsAuto.alerted = true
				alert = s.dnsAuto.streak
			}
		}
	}
	s.dnsAuto.mu.Unlock()
	if alert > 0 {
		label := via
		if report.Path.Label != "" {
			label = report.Path.Label
		}
		msg := fmt.Sprintf("The default DNS resolver %s did not answer %d measurements in a row through %s while other resolvers did. Lookups may be failing; choose another resolver on the DNS page.",
			entry.Name, alert, label)
		log.Printf("dns: %s", msg)
		s.monitor.RecordDNSResolverFail(entry.Name, label, msg, alert)
	}
}

// dnsAutoBusy is what holds the switch now: a Safe Test or an Apply.
func (s *Server) dnsAutoBusy() string {
	switch {
	case s.liveRevision() != nil:
		return feedHoldTest
	case s.applyInProgress.Load():
		return feedHoldApply
	}
	return ""
}

// dnsAutoDNSPending reports whether the saved DNS plane differs from the applied one.
func (s *Server) dnsAutoDNSPending(prof *model.Profile) bool {
	base := s.committedRevision()
	if base == nil || base.Desired == nil {
		return false
	}
	return !reflect.DeepEqual(base.Desired.Profile.DNS, prof.DNS)
}

// dnsAutoTick runs every minute (NativeDNSChainGuardLoop): a background measurement when one is due,
// then at most one decision a day.
func (s *Server) dnsAutoTick() {
	if s == nil || s.store == nil {
		return
	}
	cfg := s.config()
	if cfg.Demo || s.dnsPlatform() == "" {
		return
	}
	// The switch is opt-in, the watch is not: with the switch off the default resolver is still
	// measured every dnsAutoMeasureEvery, so "it failed 3 times in a row while others answered" reaches
	// the event log and the bot; only the daily decision needs the switch.
	enabled := cfg.DNSAutoFastest != nil && cfg.DNSAutoFastest.Enabled
	if s.dnsAutoBusy() != "" {
		return // a Safe Test or an Apply: not even a measurement, whose sockets would ride its tunnels
	}
	now := s.dnsAutoNow()
	prof := s.store.Profile()
	cur := dnsAutoDefault(prof.DNS)
	entry, known := dnsAutoEntry(cur, dnscheck.FastCatalog)

	s.dnsAuto.mu.Lock()
	decided := s.dnsAuto.decided
	tried := s.dnsAuto.tried
	var fresh []dnsAutoSample
	if known {
		for _, sm := range s.dnsAuto.samples {
			if sm.Via == dnsAutoVia(cur) && now.Sub(sm.At) < dnsAutoMaxAge {
				fresh = append(fresh, sm)
			}
		}
	}
	s.dnsAuto.mu.Unlock()

	today := !decided.IsZero() && now.Sub(decided) < dnsAutoDecideEvery
	if !known {
		if enabled && !today {
			s.dnsAutoDecide(now, dnsAutoDecision{Outcome: dnsAutoHeld,
				Reason: "the default resolver is not one of the encrypted resolvers on this card"})
		}
		return
	}
	every := dnsAutoMeasureEvery
	if enabled && len(fresh) < dnsAutoMinMeasures {
		every = dnsAutoMeasureFirst
	}
	if (len(fresh) == 0 || now.Sub(fresh[len(fresh)-1].At) >= every) && now.Sub(tried) >= dnsAutoRetryEvery {
		s.dnsAuto.mu.Lock()
		s.dnsAuto.tried = now
		s.dnsAuto.mu.Unlock()
		via := dnsAutoVia(cur)
		if chosen, ok := dnsFastVia(s.dnsFastVias(&prof), via); ok {
			s.dnsFastLaunch(via, chosen)
		} else if enabled && !today {
			s.dnsAutoDecide(now, dnsAutoDecision{Outcome: dnsAutoHeld, From: entry.Name,
				Reason: "the default resolver's way out cannot be measured from this router"})
		}
		return
	}
	if !enabled || today || len(fresh) < dnsAutoMinMeasures {
		return
	}
	s.dnsAutoDecideNow(now, cfg, &prof, cur, entry, fresh)
}

// dnsAutoDecideNow is the daily decision over fresh samples.
func (s *Server) dnsAutoDecideNow(now time.Time, cfg config.Config, prof *model.Profile, cur *model.DNSServer, entry dnscheck.FastEntry, fresh []dnsAutoSample) {
	d := dnsAutoDecision{From: entry.Name}
	if s.dnsAutoDNSPending(prof) {
		d.Outcome, d.Reason = dnsAutoHeld, "DNS changes wait in Review & Apply"
		s.dnsAutoDecide(now, d)
		return
	}
	if a := cfg.DNSAutoFastest; a != nil && !a.LastSwitchAt.IsZero() && now.Sub(a.LastSwitchAt).Abs() < dnsAutoDecideEvery {
		// Abs: a switch made while the clock stood years ahead must not hold the next one back for years.
		d.Outcome, d.Reason = dnsAutoHeld, "it switched less than a day ago"
		s.dnsAutoDecide(now, d)
		return
	}
	cands := dnsAutoCandidates(dnscheck.FastCatalog, entry)
	ids := make([]string, len(cands))
	byID := map[string]dnscheck.FastEntry{}
	for i, c := range cands {
		ids[i], byID[c.ID] = c.ID, c
	}
	winner, curMs, winMs, ok := dnsAutoPick(fresh, entry.ID, ids)
	d.FromMs = curMs
	if !ok {
		d.Outcome, d.Reason = dnsAutoKept, "no clear winner"
		s.dnsAutoDecide(now, d)
		return
	}
	to := byID[winner]
	d.To, d.ToMs = to.Name, winMs
	gen := s.store.Gen()
	latest := s.store.Profile()
	if !reflect.DeepEqual(latest.DNS, prof.DNS) {
		return // edited meanwhile: decided at the next tick
	}
	next := dnsAutoStaged(latest.DNS, dnsAutoDefault(latest.DNS), to, fresh[len(fresh)-1].Proto[winner])
	cand := latest
	cand.DNS = next
	if err := cand.ValidateDNS(); err != nil {
		d.Outcome, d.Reason = dnsAutoHeld, "the change would not validate: "+err.Error()
		s.dnsAutoDecide(now, d)
		return
	}
	if _, err := s.store.SetDNSIfGen(next, gen); err != nil {
		if errors.Is(err, store.ErrStaleGen) {
			return // another write landed between the read and this one: tried again next tick
		}
		d.Outcome, d.Reason = dnsAutoHeld, "could not save the change: "+err.Error()
		s.dnsAutoDecide(now, d)
		return
	}
	d.Outcome = dnsAutoSwitched
	d.Reason = "waits in Review & Apply"
	log.Printf("dns: auto switch staged %s (%d ms) -> %s (%d ms); waits for Apply", d.From, d.FromMs, d.To, d.ToMs)
	if err := s.dnsAutoSave(func(a *config.DNSAutoFastest) {
		a.LastSwitchAt, a.LastFrom, a.LastTo, a.LastToID, a.LastFromMs, a.LastToMs = now.UTC(), d.From, d.To, to.ID, d.FromMs, d.ToMs
	}); err != nil {
		log.Printf("dns: auto switch: could not record the switch: %v", err)
	}
	s.dnsAutoDecide(now, d)
}

func (s *Server) dnsAutoDecide(now time.Time, d dnsAutoDecision) {
	d.At = now.UTC()
	s.dnsAuto.mu.Lock()
	s.dnsAuto.decided = now
	s.dnsAuto.last = &d
	s.dnsAuto.mu.Unlock()
}

// dnsAutoSave changes the config's auto-switch block under cfgMu and saves it, rolling back on a
// failed save (memory == disk). The block is replaced, never edited in place, so a snapshot that
// shares the old pointer keeps the old values.
func (s *Server) dnsAutoSave(fn func(*config.DNSAutoFastest)) error {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	old := s.cfg.DNSAutoFastest
	next := config.DNSAutoFastest{}
	if old != nil {
		next = *old
	}
	fn(&next)
	s.cfg.DNSAutoFastest = &next
	if err := s.cfg.Save(); err != nil {
		s.cfg.DNSAutoFastest = old
		return err
	}
	return nil
}

// dnsAutoView is GET /api/dns/fast/auto.
type dnsAutoView struct {
	Enabled     bool             `json:"enabled"`
	Decision    *dnsAutoDecision `json:"decision,omitempty"`
	WaitsApply  bool             `json:"waits_apply"` // the last switch is saved but not applied
	Measures    int              `json:"measures"`    // kept for the next decision
	Needed      int              `json:"needed"`
	FailStreak  int              `json:"fail_streak"`
	MarginPct   int              `json:"margin_pct"`
	Unavailable string           `json:"unavailable,omitempty"` // why this host cannot run it
	// UnavailableVia names the default resolver's way out when that is what cannot be measured.
	UnavailableVia string `json:"unavailable_via,omitempty"`
}

func (s *Server) dnsAutoState() dnsAutoView {
	cfg := s.config()
	v := dnsAutoView{Needed: dnsAutoMinMeasures, MarginPct: int(math.Round((1 - dnsAutoMargin) * 100))}
	a := cfg.DNSAutoFastest
	if a != nil {
		v.Enabled = a.Enabled
	}
	if !cfg.Demo && s.dnsPlatform() == "" {
		v.Unavailable = "this host cannot measure encrypted resolvers"
	}
	prof := s.store.Profile()
	cur := dnsAutoDefault(prof.DNS)
	if v.Unavailable == "" && !cfg.Demo && cur != nil {
		// Measurements leave through the provider or one of the router's own tunnels. A default resolver
		// behind a proxy connection (a sing-box endpoint on OpenWrt) cannot be measured on its way out,
		// so neither the failure watch nor the switch can work for it: say so instead of staying silent.
		if via := dnsAutoVia(cur); via != "" {
			if _, ok := dnsFastVia(s.dnsFastVias(&prof), via); !ok {
				name := via
				if e := prof.EndpointByID(via); e != nil && e.Name != "" {
					name = e.Name
				} else if g := prof.GroupByID(via); g != nil && g.Name != "" {
					name = g.Name
				}
				v.UnavailableVia = name
				v.Unavailable = fmt.Sprintf("the default resolver goes out through «%s», which the router cannot measure from here (only the provider and the router's own tunnels can be measured), so it is not watched or switched", name)
			}
		}
	}
	s.dnsAuto.mu.Lock()
	if s.dnsAuto.last != nil {
		d := *s.dnsAuto.last
		v.Decision = &d
	}
	for _, sm := range s.dnsAuto.samples {
		if cur != nil && sm.Via == dnsAutoVia(cur) && s.dnsAutoNow().Sub(sm.At) < dnsAutoMaxAge {
			v.Measures++
		}
	}
	v.FailStreak = s.dnsAuto.streak
	s.dnsAuto.mu.Unlock()
	if v.Measures > dnsAutoWindow {
		v.Measures = dnsAutoWindow
	}
	// After a restart the RAM decision is gone; the last switch is on disk.
	if v.Decision == nil && a != nil && !a.LastSwitchAt.IsZero() {
		v.Decision = &dnsAutoDecision{At: a.LastSwitchAt, Outcome: dnsAutoSwitched,
			From: a.LastFrom, To: a.LastTo, FromMs: a.LastFromMs, ToMs: a.LastToMs}
	}
	if a != nil && a.LastToID != "" && cur != nil {
		if e, ok := dnsAutoEntry(cur, dnscheck.FastCatalog); ok && e.ID == a.LastToID && s.dnsAutoDNSPending(&prof) {
			v.WaitsApply = true
		}
	}
	return v
}

// handleDNSAutoState (GET /api/dns/fast/auto) answers the setting, the last decision and what it waits for.
func (s *Server) handleDNSAutoState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.dnsAutoState())
}

// handleDNSAutoSet (PUT /api/dns/fast/auto) turns the daily switch on or off. It saves at once, like
// the self-update switch: it changes what the daemon may stage, not the running configuration.
func (s *Server) handleDNSAutoSet(w http.ResponseWriter, r *http.Request) {
	var req enabledBody
	if err := decodeJSONBody(r.Body, &req); err != nil || req.Enabled == nil {
		writeErr(w, http.StatusBadRequest, enabledBodyWanted)
		return
	}
	if err := s.dnsAutoSave(func(a *config.DNSAutoFastest) { a.Enabled = *req.Enabled }); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the setting: "+err.Error())
		return
	}
	if !*req.Enabled {
		s.dnsAuto.mu.Lock()
		s.dnsAuto.decided, s.dnsAuto.tried = time.Time{}, time.Time{}
		s.dnsAuto.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, s.dnsAutoState())
}
