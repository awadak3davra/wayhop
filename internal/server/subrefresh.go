package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/importer"
	"wayhop/internal/model"
)

// subRefreshStatus records the outcome of the most recent REAL refresh attempt
// (auto loop or manual "refresh now") so the UI can show whether auto-refresh is
// actually working. A no-op refresh (no URL stored) does not touch it. Safe for
// concurrent loop-writer / handler-reader use; lives as a value field on Server
// (never copied — Server is always used by pointer).
type subRefreshStatus struct {
	mu    sync.Mutex
	last  time.Time // time of the last real attempt (zero = never)
	added int       // endpoints added on that attempt
	err   string    // that attempt's error ("" = success)
	// skipped is how many entries that attempt did not import or stored disabled, and skippedWhy the
	// first one's reason. A refresh that imported something else still succeeds, and without these
	// a line the provider added and this build refuses went nowhere at all: no error, no log.
	skipped    int
	skippedWhy string
	// res is the rest of that attempt's outcome: what it removed, kept, filtered out, and the
	// provider's info lines. Zero until a refresh got as far as reading the entries.
	res subRefreshResult
}

// subRefreshResult is what one refresh did beyond adding, for the panel.
type subRefreshResult struct {
	Unchanged int `json:"unchanged"` // entries already present
	Removed   int `json:"removed"`   // endpoints of this subscription it dropped, removed
	// KeptInUse are dropped endpoints kept because something uses them, KeptNames the first few
	// ("name (group X)"). Kept enabled: model.Validate refuses a disabled group member, rule target,
	// list, DNS or carrier path, so switching one off would block every Apply.
	KeptInUse int      `json:"kept_in_use"`
	KeptNames []string `json:"kept_names"`
	Filtered  int      `json:"filtered"`   // entries the include/exclude setting left out
	InfoN     int      `json:"info_count"` // entries that are the provider's messages, not servers
	Info      []string `json:"info"`       // their text (traffic left, expiry)
	Pruned    bool     `json:"pruned"`     // removing dropped endpoints was on and ran
	// AddedToGroup is how many of the new servers went into Group (config.Subscription.TargetGroup);
	// GroupSkipped says why none could (a manual group, a group that no longer exists).
	AddedToGroup int    `json:"added_to_group,omitempty"`
	Group        string `json:"group,omitempty"`
	GroupSkipped string `json:"group_skipped,omitempty"`
	groupID      string
}

// noteResult stores the last attempt's outcome beyond the added count.
func (st *subRefreshStatus) noteResult(r subRefreshResult) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.res = r
}

// resultSnapshot returns the last attempt's outcome beyond the added count.
func (st *subRefreshStatus) resultSnapshot() subRefreshResult {
	st.mu.Lock()
	defer st.mu.Unlock()
	r := st.res
	r.KeptNames = append([]string{}, r.KeptNames...)
	r.Info = append([]string{}, r.Info...)
	return r
}

// maxKeptNames caps the in-use endpoints a refresh names.
const maxKeptNames = 5

// noteSkipped stores what the last attempt left out.
func (st *subRefreshStatus) noteSkipped(n int, why string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.skipped, st.skippedWhy = n, redactSubscriptionError(why)
}

// skippedSnapshot returns what the last attempt left out.
func (st *subRefreshStatus) skippedSnapshot() (int, string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.skipped, st.skippedWhy
}

// record stores the outcome of a refresh attempt at time.Now().
func (st *subRefreshStatus) record(added int, err error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.last = time.Now()
	st.added = added
	if err != nil {
		st.err = redactSubscriptionError(err.Error())
	} else {
		st.err = ""
	}
}

// snapshot returns a consistent copy of the last-attempt status for the API.
func (st *subRefreshStatus) snapshot() (last time.Time, added int, errStr string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.last, st.added, st.err
}

// errSubConfig marks a refreshSubscriptionOnce failure caused by the stored
// configuration itself (empty/invalid URL, bad scheme) rather than an upstream
// fetch failure. handleSubRefreshNow maps it to 400 (client/config error) while
// genuine fetch/Do/non-200 failures stay 502 (bad gateway). Wrapped so callers
// can distinguish via errors.Is.
var errSubConfig = errors.New("subscription config error")

// refreshSubscriptionOnce re-fetches the stored subscription URL and ADDS any
// newly-rotated endpoints to the profile. It is purely additive: an endpoint the
// provider dropped is intentionally NEVER deleted (preserve-all-functionality), and
// a re-fetch of unchanged content adds nothing (importer.DedupeNew). Returns the
// number of new endpoints saved. A "" URL is a no-op (0, nil). Never panics.
func (s *Server) refreshSubscriptionOnce(ctx context.Context) (added int, err error) {
	c := s.config()
	raw := c.Subscription.URL
	if raw == "" {
		return 0, nil // nothing stored to refresh — not a real attempt, don't record status
	}
	// Record the outcome of this real attempt (named returns are read at return time)
	// so the UI can show last-refreshed time / added count / last error.
	skipped, skippedWhy := 0, ""
	skip := func(why string) {
		if skipped++; skippedWhy == "" {
			skippedWhy = why
		}
	}
	var res subRefreshResult
	defer func() {
		s.subStatus.record(added, err)
		s.subStatus.noteSkipped(skipped, skippedWhy)
		s.subStatus.noteResult(res)
		if skipped > 0 {
			log.Printf("subscription refresh: %d entr(ies) not imported or stored disabled, first: %s",
				skipped, redactSubscriptionError(skippedWhy))
		}
	}()

	// Re-check the scheme even though import already did: the stored value could
	// have been edited in config.json, and the SSRF guard runs at dial time only.
	u, perr := url.Parse(raw)
	if perr != nil {
		return 0, fmt.Errorf("%w: parse subscription url: %v", errSubConfig, perr)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return 0, fmt.Errorf("%w: subscription url must be an http(s) URL, got %q", errSubConfig, u.Scheme)
	}
	// Same for the HWID (see errStoredHWID).
	if h := c.Subscription.HWID; h != "" && !validHWID(h) {
		return 0, fmt.Errorf("%w: %v", errSubConfig, errStoredHWID)
	}
	// And the filter, before anything is fetched: one that no longer compiles (config.json edited by
	// hand) would otherwise let everything through, and with removal on that is not a harmless default.
	filter, ferr := compileSubFilter(c.Subscription)
	if ferr != nil {
		return 0, fmt.Errorf("%w: %v", errSubConfig, ferr)
	}

	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, raw, nil)
	if err != nil {
		return 0, fmt.Errorf("%w: build subscription request: %v", errSubConfig, err)
	}
	setSubscriptionHeaders(req.Header, c.Subscription.UserAgent, c.Subscription.HWID, s.detectedPlatform())

	resp, err := s.subscriptionFetchClient().Do(req) // SSRF-guarded (blockInternalDial)
	if err != nil {
		return 0, fmt.Errorf("fetch subscription: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, errors.New(subscriptionStatusError(resp.Status, resp.StatusCode, c.Subscription.HWID))
	}

	b, rerr := io.ReadAll(io.LimitReader(resp.Body, subscriptionMaxBytes+1)) // the panel's preview reads the same
	if rerr == nil && len(b) > subscriptionMaxBytes {
		// Read one byte past the cap: at exactly the cap a larger answer read as a clean EOF and its
		// first 8 MiB were imported as the whole subscription.
		rerr = fmt.Errorf("the subscription is larger than %d bytes", subscriptionMaxBytes)
	}
	if rerr != nil {
		// A mid-body connection drop returns io.ErrUnexpectedEOF with a partial body.
		// Discarding it (and parsing the truncation) would record a FAILED fetch as a
		// success — masking a failing subscription source and possibly adding truncated
		// endpoints. Fail the attempt so subStatus records the real error. (Hitting the
		// 8 MiB LimitReader cap is a clean EOF, not an error, so a normal large body is
		// unaffected.)
		return 0, fmt.Errorf("read subscription body: %w", rerr)
	}
	parsed, perrs := importer.ParseSubscription(string(b))
	// Per-line parse errors are non-fatal when SOMETHING parsed — a provider mixing in a protocol
	// this build cannot read should not fail the whole refresh. But a body that yielded NOTHING is
	// a different outcome entirely, and it used to return (0, nil): the panel then rendered
	// "Last refreshed 2m ago (+0 new)", which is what an up-to-date subscription looks like. A
	// captive portal, an HTML error page or a provider outage serving an empty payload all read as
	// "you are up to date". Nothing usable came back, and that is worth saying.
	//
	// The provider's info entries (traffic left, expiry) are taken out first and said, not imported:
	// an answer holding only those (an expired account) is the provider talking, not an empty body,
	// and it succeeds with nothing to add or remove.
	split := splitSubscription(string(b), parsed, perrs, filter)
	res.InfoN, res.Info, res.Filtered = split.infoN, split.info, split.filtered
	perrs = split.errs
	if len(parsed) == 0 && (split.infoN == 0 || len(perrs) > 0) {
		if len(perrs) > 0 {
			return 0, fmt.Errorf("subscription returned nothing usable: %d line(s) failed to parse, first: %s",
				len(perrs), perrs[0])
		}
		return 0, fmt.Errorf("subscription returned no connections (%d bytes of unrecognised content)", len(b))
	}
	for _, perr := range perrs {
		skip(perr)
	}

	// Add only endpoints whose CONTENT is genuinely new. A refresh re-parses the SAME
	// links (ParseSubscription gives them stable IDs), so DedupeNew's "an ID match is an
	// in-place update, keep it" rule (built for bulk import) would re-add them on every
	// refresh. For refresh we want content-new ONLY, and we must never overwrite an
	// endpoint the user has since edited — so filter purely by ContentKey. The include/exclude
	// setting has already been applied (split.keep).
	origin := subscriptionOrigin(raw)
	present := make(map[string]bool, len(split.keep)) // ContentKeys the subscription lists now
	existing := s.store.Profile().Endpoints
	seen := make(map[string]bool, len(existing))
	for i := range existing {
		seen[importer.ContentKey(existing[i])] = true
	}
	var toAdd []model.Endpoint
	for _, e := range split.keep {
		if e.ID == "" {
			continue
		}
		ck := importer.ContentKey(e)
		present[ck] = true
		if seen[ck] {
			res.Unchanged++
			continue // already present by content — additive, never duplicate or overwrite
		}
		seen[ck] = true // also dedupe within this batch
		e.Origin = origin
		toAdd = append(toAdd, e)
	}
	// Removal runs only on an answer that listed servers: an empty one is a provider error or a
	// block page, and one the filter emptied is a filter that no longer matches the provider's names.
	// Either way "nothing is listed any more" is not what happened, and deleting on it would empty the
	// profile on the provider's bad day.
	prune := c.Subscription.PruneOn() && len(present) > 0
	// Persist all content-new endpoints in ONE write, not one-per-endpoint: a per-endpoint
	// UpsertEndpoint loop rewrites the whole growing profile and fsyncs each time (O(N^2) + flash
	// wear), which a large or content-rotating subscription would drive on every refresh tick.
	if len(toAdd) == 0 && !prune {
		return 0, nil
	}
	if len(toAdd) > 0 {
		// Re-slug any content-new endpoint whose import-generated ID (proto+server+port)
		// collides with an EXISTING endpoint that has different content — a user-edited
		// endpoint (same ID, edited credential/TLS) or a provider credential rotation.
		// UpsertEndpoints is ID-keyed, so persisting a colliding ID would silently OVERWRITE
		// that endpoint (clobbering the user's edit — the very thing this function's contract
		// forbids). DedupeNew re-slugs the collider to a fresh unique ID so it is ADDED, not
		// clobbered. toAdd is already content-new (ContentKey filter above), so DedupeNew's
		// in-place-update and content-duplicate branches never fire here — only its
		// ID-collision re-slug — and unchanged endpoints are never re-added.
		toAdd, _ = importer.DedupeNew(existing, toAdd)

		// The same line the manual paths hold, on the path that needs it most: this runs on a timer,
		// so a provider rotating in a protocol this router cannot carry would otherwise arrive
		// enabled with nobody present to read a warning.
		//
		// Disabled rather than dropped. A refresh exists to keep the exits current, and silently
		// discarding one would leave the operator wondering where it went; stored-but-disabled is
		// visible in the list, and Apply refuses to activate it anyway.
		//
		// Unknown aborts the refresh instead. There is no caller to answer 503 to, and guessing in
		// either direction on an unfinished probe is worse than trying again on the next tick.
		for i := range toAdd {
			code, msg := s.gateEndpoint(ctx, toAdd[i])
			switch code {
			case 0:
			case http.StatusServiceUnavailable:
				return 0, fmt.Errorf("capabilities are still unknown, so this refresh would be a guess")
			default:
				toAdd[i].Enabled = false
				skip(toAdd[i].Name + ": stored disabled: " + msg)
			}
			// One the core cannot load at all would fail model.Validate and so every Apply.
			if p := model.EndpointParamProblem(&toAdd[i]); toAdd[i].Enabled && p != "" {
				toAdd[i].Enabled = false
				skip(toAdd[i].Name + ": stored disabled: " + p)
			}
		}

	}
	if uerr := s.store.Reconcile(func(p *model.Profile) bool {
		return s.mergeSubscription(p, c, toAdd, origin, present, prune, &res)
	}); uerr != nil {
		res.Removed, res.KeptInUse, res.KeptNames, res.Pruned = 0, 0, nil, false
		return 0, fmt.Errorf("persist subscription endpoints: %w", uerr)
	}
	if res.AddedToGroup > 0 && s.monitor != nil {
		s.monitor.RecordSubUpdate(res.groupID, res.Group, fmt.Sprintf("+%d", res.AddedToGroup))
	}
	if res.AddedToGroup > 0 {
		log.Printf("subscription refresh: %d new server(s) added to group %q (staged for Apply)", res.AddedToGroup, res.Group)
	}
	return len(toAdd), nil
}

// mergeSubscription writes one refresh into p, under the store's write lock: it adds toAdd (by ID, as
// UpsertEndpoints did) and, when prune is set, removes the endpoints of this origin whose content the
// subscription no longer lists. One that something uses is kept as it is and counted in res. It
// reports whether p changed.
//
// Only endpoints carrying this origin are candidates. An endpoint with no origin is the operator's,
// including every one stored before origins existed; one from another subscription URL is that
// subscription's business.
func (s *Server) mergeSubscription(p *model.Profile, c config.Config, toAdd []model.Endpoint, origin string,
	present map[string]bool, prune bool, res *subRefreshResult) bool {
	changed := len(toAdd) > 0
	if changed {
		idx := make(map[string]int, len(p.Endpoints))
		for i := range p.Endpoints {
			idx[p.Endpoints[i].ID] = i
		}
		for _, e := range toAdd {
			e.Import = "" // never stored (model.Endpoint.Import)
			if i, ok := idx[e.ID]; ok {
				p.Endpoints[i] = e
				continue
			}
			idx[e.ID] = len(p.Endpoints)
			p.Endpoints = append(p.Endpoints, e)
		}
		addToTargetGroup(p, c.Subscription.TargetGroup, toAdd, res)
	}
	if !prune || origin == "" {
		return changed
	}
	res.Pruned = true
	gone := map[string]bool{}
	for _, e := range p.Endpoints {
		if e.Origin != origin || present[importer.ContentKey(e)] {
			continue
		}
		if why := endpointInUse(p, c, e.ID); why != "" {
			res.KeptInUse++
			if len(res.KeptNames) < maxKeptNames {
				res.KeptNames = append(res.KeptNames, e.Name+" ("+why+")")
			}
			continue
		}
		gone[e.ID] = true
	}
	if len(gone) == 0 {
		return changed
	}
	kept := p.Endpoints[:0]
	for _, e := range p.Endpoints {
		if gone[e.ID] {
			res.Removed++
			continue
		}
		kept = append(kept, e)
	}
	p.Endpoints = kept
	return true
}

// addToTargetGroup puts the new servers that can run into the subscription's target group (automation
// item c). Only a group that chooses by itself takes them: a manual group's member is the operator's
// pick, and a new server there would change nothing but the list. Runs inside the refresh's one write.
func addToTargetGroup(p *model.Profile, target string, toAdd []model.Endpoint, res *subRefreshResult) {
	if target == "" || len(toAdd) == 0 {
		return
	}
	var g *model.Group
	for i := range p.Groups {
		if p.Groups[i].ID == target {
			g = &p.Groups[i]
			break
		}
	}
	if g == nil {
		res.GroupSkipped = "the group no longer exists"
		return
	}
	res.Group, res.groupID = nameOrID(g.Name, g.ID), g.ID
	if g.Type == model.GroupSelector {
		res.GroupSkipped = "a manual group takes no new servers by itself"
		return
	}
	has := make(map[string]bool, len(g.Members))
	for _, m := range g.Members {
		has[m] = true
	}
	members := append([]string(nil), g.Members...)
	for _, e := range toAdd {
		if !e.Enabled || has[e.ID] {
			continue
		}
		has[e.ID] = true
		members = append(members, e.ID)
		res.AddedToGroup++
	}
	g.Members = members
}

// SubscriptionRefreshLoop periodically re-fetches the stored subscription URL and
// adds newly-rotated endpoints, when the user has opted in (Subscription.RefreshHours
// > 0 and a URL is set). It ticks hourly and re-reads config each tick so a Settings
// change takes effect without a restart; an actual refresh runs only once the configured
// interval has elapsed (and once promptly on the first eligible tick). No-op in demo mode.
func (s *Server) SubscriptionRefreshLoop(ctx context.Context) {
	t := time.NewTicker(1 * time.Hour)
	defer t.Stop()
	var lastRefresh time.Time // zero until the first refresh runs
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c := s.config()
		if c.Demo { // must not touch host state / make network calls in demo mode
			continue
		}
		sub := c.Subscription
		if sub.RefreshHours <= 0 || sub.URL == "" {
			continue // refresh disabled or nothing to refresh
		}
		now := time.Now()
		interval := time.Duration(sub.RefreshHours) * time.Hour
		if !lastRefresh.IsZero() && now.Sub(lastRefresh) < interval {
			continue // not due yet
		}
		n, err := s.refreshSubscriptionOnce(ctx)
		lastRefresh = now
		if err != nil {
			log.Printf("subscription refresh: %s", redactSubscriptionError(err.Error()))
			continue
		}
		log.Printf("subscription refresh: +%d endpoints", n)
	}
}

// handleSubAutoRefresh sets the subscription auto-refresh interval (hours; 0 = off,
// max 168 = one week). Same-origin-guarded (a panel action). Opt-in: it does not
// start refreshing until a positive interval is set and a URL has been imported.
func (s *Server) handleSubAutoRefresh(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Hours int `json:"hours"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if body.Hours < 0 || body.Hours > 168 {
		writeErr(w, http.StatusBadRequest, "hours must be between 0 (off) and 168 (one week)")
		return
	}
	s.cfgMu.Lock()
	prev := s.cfg.Subscription.RefreshHours
	s.cfg.Subscription.RefreshHours = body.Hours
	url := s.cfg.Subscription.URL
	err := s.cfg.Save()
	if err != nil {
		s.cfg.Subscription.RefreshHours = prev // roll back in-memory on a failed Save: keep memory == disk
	}
	s.cfgMu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "save failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"refresh_hours": body.Hours,
		"configured":    url != "",
		"source":        redactSubscriptionSource(url),
	})
}

// handleSubRefreshNow re-fetches the stored subscription URL immediately ("refresh
// now") and reports how many new endpoints were added. Same-origin-guarded.
func (s *Server) handleSubRefreshNow(w http.ResponseWriter, r *http.Request) {
	added, err := s.refreshSubscriptionOnce(r.Context())
	if err != nil {
		publicErr := redactSubscriptionError(err.Error())
		// A config/validation error (empty/invalid URL, bad scheme) is the client's
		// fault → 400. Only an actual upstream fetch/Do/non-200 failure is a 502.
		if errors.Is(err, errSubConfig) {
			writeErr(w, http.StatusBadRequest, "refresh failed: "+publicErr)
			return
		}
		writeErr(w, http.StatusBadGateway, "refresh failed: "+publicErr)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"added": added, "result": s.subStatus.resultSnapshot()})
}

// handleSubOptions saves the subscription's include/exclude filter and whether a refresh removes the
// endpoints it dropped. A filter that does not compile is refused, so a refresh never meets one.
func (s *Server) handleSubOptions(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Include     string `json:"include"`
		Exclude     string `json:"exclude"`
		MatchServer bool   `json:"match_server"`
		Prune       bool   `json:"prune"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	next := config.Subscription{Include: strings.TrimSpace(body.Include), Exclude: strings.TrimSpace(body.Exclude),
		MatchServer: body.MatchServer}
	if _, err := compileSubFilter(next); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	prune := body.Prune
	s.cfgMu.Lock()
	sub := &s.cfg.Subscription
	prev := *sub
	sub.Include, sub.Exclude, sub.MatchServer, sub.Prune = next.Include, next.Exclude, next.MatchServer, &prune
	err := s.cfg.Save()
	if err != nil {
		*sub = prev // keep memory == disk
	}
	s.cfgMu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "save failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"include": next.Include, "exclude": next.Exclude,
		"match_server": next.MatchServer, "prune": prune})
}

// handleSubTarget sets (or with "" clears) the exit group a refresh adds new servers to
// (config.Subscription.TargetGroup). The panel sets it when the operator adds an import to a group,
// and Settings > Automation switches it off. A manual group is refused: it never takes servers by itself.
func (s *Server) handleSubTarget(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Group string `json:"group"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	id := strings.TrimSpace(body.Group)
	if id != "" {
		p := s.store.Profile()
		g := p.GroupByID(id)
		if g == nil {
			writeErr(w, http.StatusNotFound, "no such group")
			return
		}
		if g.Type == model.GroupSelector {
			writeErr(w, http.StatusBadRequest, "a manual group takes no new servers by itself; pick a fastest or in-order group")
			return
		}
	}
	s.cfgMu.Lock()
	prev := s.cfg.Subscription.TargetGroup
	s.cfg.Subscription.TargetGroup = id
	err := s.cfg.Save()
	if err != nil {
		s.cfg.Subscription.TargetGroup = prev // keep memory == disk
	}
	s.cfgMu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "save failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"target_group": id})
}
