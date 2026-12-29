package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"wayhop/internal/cidrfeed"
	"wayhop/internal/config"
	"wayhop/internal/generator"
	"wayhop/internal/importer"
	"wayhop/internal/model"
)

// subRefreshStatus records the outcome of the most recent REAL refresh attempt
// (auto loop or manual "refresh now") so the UI can show whether auto-refresh is
// actually working. A no-op refresh (no URL stored) does not touch it. Safe for
// concurrent loop-writer / handler-reader use; lives as a value field on Server
// (never copied — Server is always used by pointer).
type subRefreshStatus struct {
	// run serializes refreshes. The timer, the panel's "Refresh now" and the bot can each start one,
	// and two at once both read the profile before either wrote: the second then stored its copy of a
	// server over the first's, an edit made in between included.
	run sync.Mutex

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
	// present are the ContentKeys the last successful refresh listed, and origin the origin it
	// stamped. Another subscription dropping a server hands it to this one instead of removing it
	// while this one lists it (mergeSubscriptionWith); RAM only, so after a restart a subscription
	// takes part once it has refreshed.
	present map[string]bool
	origin  string
	// digests is what each of those entries said (importer.EntryDigest, by ContentKey; 0 when the
	// answer listed the server twice, differently): the next refresh tells by it that the provider
	// changed a setting the key leaves out, and not that the operator did.
	digests map[string]uint64
}

// subscriptionMaxServers bounds what one answer may add: 8 MiB of short links are tens of thousands of
// servers, all saved to flash and compiled on every Apply, by a timer with nobody watching. Real
// subscriptions have tens, the large ones a few hundred.
const subscriptionMaxServers = 2000

// subscriptionMaxStored bounds what those servers take in profile.json, at some 700 bytes each: the
// count alone lets each be tens of kilobytes, all of it written to flash.
const subscriptionMaxStored = 4 << 20

// notePresent stores what a successful refresh listed.
func (st *subRefreshStatus) notePresent(origin string, present map[string]bool, digests map[string]uint64) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.origin, st.present, st.digests = origin, present, digests
}

// digestOf is the EntryDigest the last successful refresh of origin listed ck with, 0 when unknown.
func (st *subRefreshStatus) digestOf(origin, ck string) uint64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	if origin == "" || st.origin != origin {
		return 0
	}
	return st.digests[ck]
}

// forget clears what the last attempt reported. A subscription given another link has not been
// refreshed under it yet: the old link's error, counts and list belong to the old link, and the
// list would still hand that link's servers to this subscription.
func (st *subRefreshStatus) forget() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.last, st.added, st.err = time.Time{}, 0, ""
	st.skipped, st.skippedWhy, st.res = 0, "", subRefreshResult{}
	st.present, st.origin, st.digests = nil, "", nil
}

// listedBy returns the origin of the last successful refresh and whether it listed ck.
func (st *subRefreshStatus) listedBy(ck string) (string, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.origin, st.origin != "" && st.present[ck]
}

// subStatusFor is the refresh status of subscription id: the primary's is s.subStatus, each other
// one's is kept by ID.
func (s *Server) subStatusFor(c config.Config, id string) *subRefreshStatus {
	if id == "" || id == config.SubIDOf(c.Subscription) {
		return &s.subStatus
	}
	s.subStatusMu.Lock()
	defer s.subStatusMu.Unlock()
	if s.subStatuses == nil {
		s.subStatuses = map[string]*subRefreshStatus{}
	}
	st := s.subStatuses[id]
	if st == nil {
		st = &subRefreshStatus{}
		s.subStatuses[id] = st
	}
	return st
}

// subRefreshResult is what one refresh did beyond adding, for the panel.
type subRefreshResult struct {
	Unchanged int `json:"unchanged"` // entries already present, Updated of them with new settings
	Removed   int `json:"removed"`   // endpoints of this subscription it dropped, removed
	// HandedOver are endpoints this subscription dropped that another one still lists: they became
	// that one's, kept as they were.
	HandedOver int `json:"handed_over,omitempty"`
	// Updated are entries the provider changed (a rotated password, another SNI) that were taken into
	// the stored endpoint: its id, name and switch stay, so what refers to it follows the new settings.
	Updated int `json:"updated,omitempty"`
	// HeldBack are dropped endpoints kept because the answer looked partial (subCollapse): it listed
	// fewer than half of the servers this subscription holds.
	HeldBack int `json:"held_back,omitempty"`
	// KeptInUse are dropped endpoints kept because something uses them, KeptNames the first few
	// ("name (group X)"). Kept enabled: model.Validate refuses a disabled group member, rule target,
	// list, DNS or carrier path, so switching one off would block every Apply.
	KeptInUse int      `json:"kept_in_use"`
	KeptNames []string `json:"kept_names"`
	Filtered  int      `json:"filtered"`   // entries the include/exclude setting left out
	InfoN     int      `json:"info_count"` // entries that are the provider's messages, not servers
	Info      []string `json:"info"`       // their text (traffic left, expiry)
	Pruned    bool     `json:"pruned"`     // removing dropped endpoints was on and ran
	// Ungrouped counts the memberships of fastest and in-order groups taken from stored endpoints this
	// subscription no longer offers as servers: its info entries (traffic left, expiry), placeholders,
	// and the entries its filter leaves out. Such an endpoint never connects, or the operator asked
	// for it not to be used, and a group that tests it kept failing. A group they would leave empty
	// keeps them.
	Ungrouped int `json:"ungrouped,omitempty"`
	// FilteredStored is how many stored endpoints of this subscription the filter (or the info
	// detector) now leaves out and that stay because removal is off or something else uses them.
	FilteredStored int `json:"filtered_stored,omitempty"`
	// XHTTPReleased are XHTTP endpoints WayHop had held off for want of XHTTP (model.Endpoint.XHTTPHeld)
	// that this refresh switched on, the core being sing-box-extended now. XHTTPHeld are those still
	// held, XHTTPHeldWhy the reason; XHTTPOff are this subscription's XHTTP endpoints that are off
	// without that mark (switched off by the operator, or held by a build before the mark existed),
	// which the refresh leaves off and names.
	XHTTPReleased int    `json:"xhttp_released,omitempty"`
	XHTTPHeld     int    `json:"xhttp_held,omitempty"`
	XHTTPHeldWhy  string `json:"xhttp_held_reason,omitempty"`
	XHTTPOff      int    `json:"xhttp_off,omitempty"`
	// AddedToGroup is how many of the new servers went into Group (config.Subscription.TargetGroup);
	// GroupSkipped says why none could (a manual group, a group that no longer exists).
	AddedToGroup int    `json:"added_to_group,omitempty"`
	Group        string `json:"group,omitempty"`
	GroupSkipped string `json:"group_skipped,omitempty"`
	groupID      string
	added        int // endpoints stored as new
	restated     int // of Updated, those counted in Unchanged already (subMergeExtra.restated)
	// updatedOff names the endpoints updated in place that stay switched off although this router can
	// carry the new entry: whether the operator or an earlier refresh switched one off is not recorded,
	// so the switch is left alone and the refresh says so.
	updatedOff []string
	listed     int // servers the answer lists for this subscription, after its filter
	wanted     int // stored endpoints of this subscription the filter still asks for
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

// refreshSubscriptionOnce re-fetches the stored subscription URL and brings the profile up to it
// in one write (mergeSubscription): new servers are added, an entry the provider changed is taken
// into its stored endpoint, and, with removal on, servers it dropped are removed unless something
// uses them or the answer looks partial. A re-fetch of unchanged content writes nothing. Returns the
// number of new endpoints saved. A "" URL is a no-op (0, nil). One refresh runs at a time.
func (s *Server) refreshSubscriptionOnce(ctx context.Context) (added int, err error) {
	return s.refreshSub(ctx, "")
}

// errNoSuchSub is a refresh of a subscription ID that is not configured.
var errNoSuchSub = errors.New("no such subscription")

// refreshSub is refreshSubscriptionOnce for subscription id ("" is the first). Every refresh, of any
// subscription, runs alone (s.subStatus.run).
func (s *Server) refreshSub(ctx context.Context, id string) (added int, err error) {
	s.subStatus.run.Lock()
	defer s.subStatus.run.Unlock()
	c := s.config()
	subp := c.SubByID(id)
	if subp == nil {
		return 0, fmt.Errorf("%w: %w %q", errSubConfig, errNoSuchSub, id)
	}
	sub := *subp
	st := s.subStatusFor(c, config.SubIDOf(sub))
	raw := sub.URL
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
		st.record(added, err)
		st.noteSkipped(skipped, skippedWhy)
		st.noteResult(res)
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
	if h := sub.HWID; h != "" && !validHWID(h) {
		return 0, fmt.Errorf("%w: %v", errSubConfig, errStoredHWID)
	}
	// And the filter, before anything is fetched: one that no longer compiles (config.json edited by
	// hand) would otherwise let everything through, and with removal on that is not a harmless default.
	filter, ferr := compileSubFilter(sub)
	if ferr != nil {
		return 0, fmt.Errorf("%w: %v", errSubConfig, ferr)
	}

	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, raw, nil)
	if err != nil {
		return 0, fmt.Errorf("%w: build subscription request: %v", errSubConfig, err)
	}
	setSubscriptionHeaders(req.Header, sub.UserAgent, sub.HWID, s.detectedPlatform())

	resp, err := s.subscriptionFetchClient().Do(req) // SSRF-guarded (blockInternalDial)
	if err != nil {
		return 0, fmt.Errorf("fetch subscription: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, errors.New(subscriptionStatusError(resp.Status, resp.StatusCode, sub.HWID))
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
	if len(parsed) > subscriptionMaxServers {
		return 0, fmt.Errorf("the subscription lists %d servers; WayHop takes at most %d, so none was added", len(parsed), subscriptionMaxServers)
	}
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
		if cidrfeed.LooksLikeHTML(resp.Header.Get("Content-Type"), b) {
			return 0, errSubWebPage
		}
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
	entries := make(map[string]model.Endpoint, len(split.keep)) // by ContentKey, those stored already
	digests := make(map[string]uint64, len(split.keep))
	stored := 0
	for _, e := range split.keep {
		if e.ID == "" {
			continue
		}
		ck := importer.ContentKey(e)
		present[ck] = true
		d := importer.EntryDigest(e)
		if first, twice := digests[ck]; !twice {
			digests[ck] = d
			if seen[ck] {
				entries[ck] = e
			}
		} else if first != d {
			digests[ck] = 0 // two entries for one server: neither is a change of the other
			delete(entries, ck)
		}
		if seen[ck] {
			res.Unchanged++
			continue // already present by content — additive, never duplicate or overwrite
		}
		seen[ck] = true // also dedupe within this batch
		e.Origin = origin
		toAdd = append(toAdd, e)
		if b, merr := json.Marshal(e); merr == nil {
			stored += len(b)
		}
		if stored > subscriptionMaxStored {
			return 0, fmt.Errorf("the subscription's servers take more than %d MiB to store, so none was added", subscriptionMaxStored>>20)
		}
	}
	// A stored endpoint the answer lists is this subscription's from here on, whoever stored it: one
	// from before origins existed, or from this subscription under an earlier URL (a reset token).
	// Without that, a refresh could only ever remove what a refresh of this very URL had added
	// (mergeSubscriptionWith).
	// Removal runs only on an answer that listed servers: an empty one is a provider error or a
	// block page, and one the filter emptied is a filter that no longer matches the provider's names.
	// Either way "nothing is listed any more" is not what happened, and deleting on it would empty the
	// profile on the provider's bad day.
	prune := sub.PruneOn() && len(present) > 0
	// The other subscriptions: what one of them owns stays its own, and what this one drops goes to
	// one that listed it last time rather than away.
	others := map[string]bool{}
	var otherSt []*subRefreshStatus
	for _, o := range c.SubList() {
		if config.SubIDOf(o) == config.SubIDOf(sub) || o.URL == "" {
			continue
		}
		if oo := subscriptionOrigin(o.URL); oo != "" && oo != origin {
			others[oo] = true
		}
		otherSt = append(otherSt, s.subStatusFor(c, config.SubIDOf(o)))
	}
	handOff := func(ck string) string {
		for _, o := range otherSt {
			// Only to an origin a configured subscription has now: one that listed it under a URL it
			// has since replaced would leave the server owned by nobody, never pruned again.
			if oo, ok := o.listedBy(ck); ok && oo != origin && others[oo] {
				return oo
			}
		}
		return ""
	}
	// XHTTP endpoints of this subscription held off for want of XHTTP go back on once the core has it,
	// through the same gate as a save; those still held, and those off without the mark, are said on
	// every refresh, not only the one that stored them.
	coreVer := s.coreVersion(c)
	extended := generator.CoreIsExtended(coreVer)
	release := map[string]string{} // id -> the ContentKey it was checked with
	for i := range existing {
		e := existing[i]
		if e.Enabled || !e.UsesXHTTP() || !(e.Origin == origin || present[importer.ContentKey(e)]) {
			continue
		}
		switch {
		case !e.XHTTPHeld:
			if extended {
				res.XHTTPOff++
			}
		case extended:
			on := e
			on.Enabled = true
			if code, _ := s.gateEndpoint(ctx, on); code == 0 && importProblem(&on) == "" {
				release[e.ID] = importer.ContentKey(e)
			}
		case generator.XHTTPNeedsExtended(&e, coreVer):
			res.XHTTPHeld++
			res.XHTTPHeldWhy = generator.XHTTPNeedsExtendedReason(coreVer)
		}
	}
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
			toAdd[i].Enabled, toAdd[i].Held = false, &model.Hold{}
			if generator.XHTTPNeedsExtended(&toAdd[i], coreVer) {
				toAdd[i].HoldXHTTP() // switched on by a refresh once the core is sing-box-extended
			}
			skip(toAdd[i].Name + ": stored disabled: " + msg)
		}
		// One the core cannot load at all would fail model.Validate and so every Apply.
		if p := importProblem(&toAdd[i]); toAdd[i].Enabled && p != "" {
			toAdd[i].Enabled = false
			skip(toAdd[i].Name + ": stored disabled: " + p)
		}
		// Reality with no usable key would run as plain TLS against a Reality server: never working.
		if p := model.RealityKeyProblem(&toAdd[i]); toAdd[i].Enabled && p != "" {
			toAdd[i].Enabled = false
			skip(toAdd[i].Name + ": stored disabled: " + p)
		}
		if toAdd[i].XHTTPHeld {
			res.XHTTPHeld++
			res.XHTTPHeldWhy = generator.XHTTPNeedsExtendedReason(coreVer)
		}
	}
	// Entries stored already whose other settings the provider changed: one that both ends must have
	// alike differs from the stored one, or the entry says something else than at the last refresh.
	restated, ownInsecure := map[string]model.Endpoint{}, map[string]bool{}
	for i := range existing {
		ck := importer.ContentKey(existing[i])
		e, ok := entries[ck]
		if !ok || operatorsOwn(existing[i], e) {
			continue
		}
		if was := st.digestOf(origin, ck); importer.AgreedKey(existing[i]) != importer.AgreedKey(e) || (was != 0 && was != digests[ck]) {
			restated[ck], ownInsecure[ck] = e, !importer.InsecureRestated(was, digests[ck])
		}
	}
	for ck, e := range restated {
		code, msg := s.gateEndpoint(ctx, e)
		if code == http.StatusServiceUnavailable {
			return 0, fmt.Errorf("capabilities are still unknown, so this refresh would be a guess")
		}
		if code == 0 {
			if msg = importProblem(&e); msg == "" {
				msg = model.RealityKeyProblem(&e)
			}
		}
		if msg != "" { // the stored one may be in use, and switching it off would fail every Apply
			delete(restated, ck)
			digests[ck] = st.digestOf(origin, ck) // still to be taken, and said again
			skip(e.Name + ": the provider changed its settings, which were not taken: " + msg)
		}
	}
	// Persist everything in ONE write, not one-per-endpoint: a per-endpoint UpsertEndpoint loop
	// rewrites the whole growing profile and fsyncs each time (O(N^2) + flash wear), which a large or
	// content-rotating subscription would drive on every refresh tick. A refresh that changes nothing
	// writes nothing (store.Reconcile).
	if uerr := s.store.Reconcile(func(p *model.Profile) bool {
		return s.mergeSubscriptionWith(p, c, toAdd, origin, present, filter.keep, prune, &res,
			subMergeExtra{rejected: split.rejected, infoKeys: split.infoKeys, release: release, entries: entries, restated: restated, ownInsecure: ownInsecure, namesAreServers: split.namesAreServers,
				sub: &sub, others: others, handOff: handOff})
	}); uerr != nil {
		res.Removed, res.KeptInUse, res.KeptNames, res.Pruned = 0, 0, nil, false
		res.Updated, res.HeldBack, res.added, res.updatedOff, res.restated = 0, 0, 0, nil, 0
		res.Ungrouped, res.FilteredStored, res.XHTTPReleased = 0, 0, 0
		return 0, fmt.Errorf("persist subscription endpoints: %w", uerr)
	}
	res.Unchanged += res.Updated - res.restated
	st.notePresent(origin, present, digests)
	if res.HeldBack > 0 {
		skip(fmt.Sprintf("%d server(s) the subscription no longer lists were kept: it lists %d now and holds %d from before, "+
			"which looks like a partial answer. If the provider really dropped them, delete them in Connections",
			res.HeldBack, res.listed, res.wanted))
	}
	if res.Updated > 0 {
		log.Printf("subscription refresh: %d server(s) the provider changed were updated in place", res.Updated)
	}
	for i, name := range res.updatedOff {
		if i == 5 {
			break
		}
		skip(name + ": the provider changed its settings and they were taken, but it stays switched off as it was; switch it on in Connections to use it")
	}
	if res.AddedToGroup > 0 && s.monitor != nil {
		s.monitor.RecordSubUpdate(res.groupID, res.Group, fmt.Sprintf("+%d", res.AddedToGroup))
	}
	if res.AddedToGroup > 0 {
		log.Printf("subscription refresh: %d new server(s) added to group %q (staged for Apply)", res.AddedToGroup, res.Group)
	}
	if res.XHTTPReleased > 0 {
		log.Printf("subscription refresh: %d XHTTP server(s) switched on: the core is sing-box-extended (staged for Apply)", res.XHTTPReleased)
	}
	if res.Ungrouped > 0 {
		log.Printf("subscription refresh: %d info or filtered entr(ies) taken out of automatic groups (staged for Apply)", res.Ungrouped)
	}
	return res.added, nil
}

// subCollapseMin is the smallest set a refresh protects from a partial answer: below it, a provider
// going from three servers to one is an ordinary change.
const subCollapseMin = 4

// subCollapse reports an answer that lists fewer than half of the servers this subscription holds.
// A provider's bad day (a partial outage, a throttled or expired account that still lists one
// server) reads exactly like "the rest were dropped", and removing on it empties a working profile.
// Rotating every address at once does not trip it: the answer is as long as before.
//
// Both numbers are taken after the subscription's filter (mergeSubscription): listed is what the
// answer has for this subscription, owned the stored servers the filter still asks for. Measured by
// the whole answer, a subscription narrowed to eight servers out of a hundred was not protected: a
// partial answer of twenty with one of the eight in it is still longer than the eight. And a filter
// narrowed on purpose does not trip it, since the servers it now leaves out are not asked for.
func subCollapse(listed, owned int) bool {
	return owned >= subCollapseMin && listed*2 < owned
}

// mergeSubscription writes one refresh into p, under the store's write lock, and reports whether p
// changed. It is given what the refresh worked out from an earlier read of the profile, and decides
// against p itself, so an edit or another import made in between is neither lost nor doubled.
//
//   - A stored endpoint the answer lists takes this origin (see adopt in refreshSubscriptionOnce).
//   - An entry of toAdd whose id, or else address, is a stored endpoint's of this origin that the
//     answer no longer lists is the provider changing that entry: a rotated password, another SNI. It is taken into the
//     stored endpoint (importer.Reimport), which keeps its id, name and switch, so the group or rule
//     that names it follows the new settings instead of staying on a copy that can no longer log in.
//     This cannot overwrite an operator's edit: saving one that changes what an endpoint dials drops
//     its origin (saveEndpoint).
//   - The rest of toAdd is added, under a fresh id where its own is taken.
//   - When prune is set, the endpoints of this origin that the answer no longer lists are removed.
//     One that something uses is kept as it is and counted in res; membership of the subscription's
//     own target group, which the refresh itself gives, holds an endpoint only when the group would
//     be left empty. Nothing is removed on an answer that looks partial (subCollapse).
//
// An endpoint with no origin that the answer does not list is the operator's, including every one
// stored before origins existed that the provider had already dropped; one from another subscription
// URL is that subscription's business.
func (s *Server) mergeSubscription(p *model.Profile, c config.Config, toAdd []model.Endpoint, origin string,
	present map[string]bool, wanted func(model.Endpoint) bool, prune bool, res *subRefreshResult) bool {
	return s.mergeSubscriptionWith(p, c, toAdd, origin, present, wanted, prune, res, subMergeExtra{})
}

// operatorsOwn reports a stored connection that is the same server as a subscription's entry with a
// setting both ends must have alike changed by the operator: the edit took its origin (saveEndpoint),
// and a refresh neither adopts it nor puts the provider's value back.
func operatorsOwn(have, entry model.Endpoint) bool {
	return have.Origin == "" && importer.AgreedKey(have) != importer.AgreedKey(entry)
}

// subMergeExtra is what mergeSubscriptionWith takes beyond mergeSubscription.
type subMergeExtra struct {
	// rejected are the ContentKeys of the answer's entries left out as info entries or by the filter
	// (subSplit.rejected).
	rejected map[string]bool
	// infoKeys is the part of rejected the answer lists as info entries (subSplit.infoKeys): a stored
	// endpoint with no origin is adopted for one of these, never for what the filter leaves out.
	infoKeys map[string]bool
	// release maps the id of a held XHTTP endpoint the core can now carry to the ContentKey it was
	// checked with; it is switched on only while it is still that, and still held.
	release map[string]string
	// entries are the answer's entries, by ContentKey, that were stored already; restated those of them
	// whose provider changed a setting the key leaves out.
	entries, restated map[string]model.Endpoint
	// ownInsecure are the restated entries whose certificate-check switch the provider did not touch:
	// the stored one stays, so a new fingerprint does not turn off checks the operator turned on.
	ownInsecure map[string]bool
	// namesAreServers is subSplit.namesAreServers: a stored endpoint's name then decides nothing.
	namesAreServers bool
	// sub is the subscription refreshed; nil is c.Subscription.
	sub *config.Subscription
	// others are the origins of the other configured subscriptions: an endpoint one of them owns is
	// not taken over because this answer lists it too.
	others map[string]bool
	// handOff names the origin of another subscription that listed a ContentKey on its last
	// refresh, or "": a dropped endpoint it lists goes to it instead of being removed.
	handOff func(ck string) string
}

// targetGroup is the group the refreshed subscription adds new servers to.
func (x subMergeExtra) targetGroup(c config.Config) string {
	if x.sub != nil {
		return x.sub.TargetGroup
	}
	return c.Subscription.TargetGroup
}

// mergeSubscriptionWith is mergeSubscription, and also:
//   - a stored endpoint whose content the answer lists but leaves out (x.rejected) takes this origin,
//     as one it lists does;
//   - the endpoints subStoredReject names are taken out of the fastest and in-order groups, unless a
//     group would be left empty, and with removal on they are removed like dropped ones (unless
//     anything else uses them); with removal off they are counted;
//   - the held XHTTP endpoints of x.release are switched on and join the target group;
//   - the entries of x.restated are taken into this subscription's stored endpoints of the same
//     content, as a changed password is.
func (s *Server) mergeSubscriptionWith(p *model.Profile, c config.Config, toAdd []model.Endpoint, origin string,
	present map[string]bool, wanted func(model.Endpoint) bool, prune bool, res *subRefreshResult, x subMergeExtra) bool {
	changed := false
	live := make(map[string]bool, len(p.Endpoints))
	byID := make(map[string]int, len(p.Endpoints))
	for i := range p.Endpoints {
		ck := importer.ContentKey(p.Endpoints[i])
		live[ck] = true
		byID[p.Endpoints[i].ID] = i
		if e, ok := x.entries[ck]; ok && operatorsOwn(p.Endpoints[i], e) {
			continue
		}
		if origin != "" && (present[ck] || x.infoKeys[ck]) && p.Endpoints[i].Origin != origin && !x.others[p.Endpoints[i].Origin] {
			p.Endpoints[i].Origin = origin
			changed = true
		}
	}
	var released []model.Endpoint
	for i := range p.Endpoints {
		e := &p.Endpoints[i]
		if ck, ok := x.release[e.ID]; ok && e.XHTTPHeld && !e.Enabled && importer.ContentKey(*e) == ck {
			e.Enabled = true
			e.SettleHolds()
			released = append(released, *e)
			res.XHTTPReleased++
			changed = true
		}
	}
	if len(released) > 0 {
		addToTargetGroup(p, x.targetGroup(c), released, res)
	}
	for i := range p.Endpoints {
		old := p.Endpoints[i]
		ck := importer.ContentKey(old)
		e, ok := x.restated[ck]
		if !ok || origin == "" || old.Origin != origin {
			continue
		}
		upd := importer.Reimport(old, e)
		upd.Origin = origin
		if x.ownInsecure[ck] && upd.TLS != nil && old.TLS != nil && upd.TLS.Insecure != old.TLS.Insecure {
			tls := *upd.TLS
			tls.Insecure, upd.TLS = old.TLS.Insecure, &tls
		}
		if importer.ContentKey(upd) != ck || importer.SameEndpoint(upd, old) {
			continue
		}
		p.Endpoints[i] = upd
		res.Updated++
		res.restated++
		changed = true
	}
	if ungroupRejected(p, origin, x.rejected, present, !x.namesAreServers, res) {
		changed = true
	}
	// take puts entry e, which the answer lists for the first time, into this subscription's stored
	// endpoint i, which it no longer lists.
	take := func(i int, e model.Endpoint) bool {
		old, ck := p.Endpoints[i], importer.ContentKey(e)
		// Switched on only as the stored one is: one this router cannot carry (e.Enabled false)
		// must not switch off an endpoint a group or a rule may name, which no Apply would pass.
		if origin == "" || old.Origin != origin || present[importer.ContentKey(old)] || (old.Enabled && !e.Enabled) {
			return false
		}
		upd := importer.Reimport(old, e)
		upd.Origin = origin
		if importer.ContentKey(upd) != ck { // the next refresh would not know it again
			return false
		}
		if !old.Enabled && e.Enabled {
			res.updatedOff = append(res.updatedOff, upd.Name)
		}
		p.Endpoints[i] = upd
		live[ck] = true
		res.Updated++
		changed = true
		return true
	}
	var fresh []model.Endpoint
	for _, e := range toAdd {
		if live[importer.ContentKey(e)] {
			continue // stored by another way since this refresh read the profile
		}
		if i, ok := byID[e.ID]; ok && take(i, e) {
			continue
		}
		fresh = append(fresh, e)
	}
	// An endpoint whose own id another connection holds is stored under a number ("-2"), so the entry's
	// id finds that other one. It is then this subscription's endpoint at the same address that the
	// answer no longer lists, where there is exactly one, and one entry for it.
	address := func(e model.Endpoint) string {
		if e.Server == "" {
			return "" // a realm connection
		}
		return strings.ToLower(fmt.Sprintf("%s|%s|%d", e.Protocol, e.Server, e.Port))
	}
	lost, news := map[string][]int{}, map[string]int{}
	if len(fresh) > 0 && origin != "" {
		for i, e := range p.Endpoints {
			if e.Origin == origin && !present[importer.ContentKey(e)] {
				lost[address(e)] = append(lost[address(e)], i)
			}
		}
	}
	for _, e := range fresh {
		news[address(e)]++
	}
	left := fresh[:0]
	for _, e := range fresh {
		if at := address(e); at != "" && news[at] == 1 && len(lost[at]) == 1 && take(lost[at][0], e) {
			continue
		}
		left = append(left, e)
	}
	fresh = left
	// What the removal guard compares (subCollapse): the servers the answer lists, and the stored
	// ones of this subscription the filter still asks for. One the answer lists is asked for whatever
	// its stored name says: the operator may have renamed it out of the filter's reach.
	res.listed, res.wanted = len(present), 0
	for i := range p.Endpoints {
		if origin == "" || p.Endpoints[i].Origin != origin {
			continue
		}
		ck := importer.ContentKey(p.Endpoints[i])
		if present[ck] || ((wanted == nil || wanted(p.Endpoints[i])) && !subStoredReject(p.Endpoints[i], origin, x.rejected, present, !x.namesAreServers)) {
			res.wanted++
		}
	}
	if len(fresh) > 0 {
		// An id that is taken belongs to another endpoint (an operator's edit of the same server, a
		// second config on one host and port): the new one gets an id of its own, never that place.
		fresh, _ = importer.DedupeNew(p.Endpoints, fresh)
		for i := range fresh {
			fresh[i].Import = "" // never stored (model.Endpoint.Import)
			p.Endpoints = append(p.Endpoints, fresh[i])
		}
		addToTargetGroup(p, x.targetGroup(c), fresh, res)
		res.added = len(fresh)
		changed = changed || len(fresh) > 0
	}
	if !prune || origin == "" {
		for _, e := range p.Endpoints {
			if origin != "" && subStoredReject(e, origin, x.rejected, present, !x.namesAreServers) {
				res.FilteredStored++
			}
		}
		return changed
	}
	var dropped []int
	for i := range p.Endpoints {
		ck := importer.ContentKey(p.Endpoints[i])
		if p.Endpoints[i].Origin != origin || present[ck] {
			continue
		}
		// Another subscription lists it: it is that one's now, kept with its id, switch and groups.
		if x.handOff != nil {
			if to := x.handOff(ck); to != "" {
				p.Endpoints[i].Origin = to
				res.HandedOver++
				changed = true
				continue
			}
		}
		dropped = append(dropped, i)
	}
	if subCollapse(res.listed, res.wanted) {
		res.HeldBack = len(dropped)
		return changed
	}
	res.Pruned = true
	// The group new servers join by themselves. Its membership is the refresh's own doing, so it does
	// not make a dropped server "in use" as an operator's reference does: held that way, nothing in
	// the group was ever removed and it grew by every server the provider had ever listed.
	var target *model.Group
	for i := range p.Groups {
		if g := &p.Groups[i]; g.ID == x.targetGroup(c) && g.ID != "" && g.Type != model.GroupSelector {
			target = g
		}
	}
	targetID := ""
	if target != nil {
		targetID = target.ID
	}
	gone := map[string]bool{}
	keep := func(e model.Endpoint, why string) {
		res.KeptInUse++
		if len(res.KeptNames) < maxKeptNames {
			res.KeptNames = append(res.KeptNames, e.Name+" ("+why+")")
		}
	}
	for _, i := range dropped {
		e := p.Endpoints[i]
		if why := endpointInUseOutside(p, c, e.ID, targetID); why != "" {
			keep(e, why)
			if subStoredReject(e, origin, x.rejected, present, !x.namesAreServers) {
				res.FilteredStored++
			}
			continue
		}
		gone[e.ID] = true
	}
	if target != nil {
		var stay []string
		leaving := 0
		for _, m := range target.Members {
			if gone[m] {
				leaving++
				continue
			}
			stay = append(stay, m)
		}
		switch {
		case leaving == 0:
		case len(stay) == 0:
			// Every member was dropped and nothing new came: an empty group fails every Apply.
			for _, i := range dropped {
				if e := p.Endpoints[i]; gone[e.ID] && memberOf(target.Members, e.ID) {
					delete(gone, e.ID)
					keep(e, "group "+target.Name)
				}
			}
		default:
			target.Members = stay
		}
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

// ungroupRejected takes the endpoints subStoredReject names for origin out of every fastest and
// in-order group, and reports whether it changed p. A manual group's member is the operator's pick
// and stays; a group that would be left with no member keeps them, since an empty group fails every
// Apply. Their own entry is not touched here: removing it is the removal setting's (mergeSubscription).
func ungroupRejected(p *model.Profile, origin string, rejected, present map[string]bool, byName bool, res *subRefreshResult) bool {
	out := map[string]bool{}
	for _, e := range p.Endpoints {
		if subStoredReject(e, origin, rejected, present, byName) {
			out[e.ID] = true
		}
	}
	if len(out) == 0 {
		return false
	}
	changed := false
	for i := range p.Groups {
		g := &p.Groups[i]
		if g.Type == model.GroupSelector {
			continue
		}
		stay := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			if !out[m] {
				stay = append(stay, m)
			}
		}
		if len(stay) == len(g.Members) || len(stay) == 0 {
			continue
		}
		res.Ungrouped += len(g.Members) - len(stay)
		g.Members = stay
		changed = true
	}
	return changed
}

func memberOf(members []string, id string) bool {
	for _, m := range members {
		if m == id {
			return true
		}
	}
	return false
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
// interval has elapsed (and once promptly on the first eligible tick), or sooner after one
// that failed (subAttempt.due). No-op in demo mode.
func (s *Server) SubscriptionRefreshLoop(ctx context.Context) {
	t := time.NewTicker(1 * time.Hour)
	defer t.Stop()
	tried := map[string]subAttempt{} // per subscription ID; absent until its first refresh runs
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.subRefreshTick(ctx, tried, time.Now())
	}
}

// subAttempt is the loop's last refresh of one subscription.
type subAttempt struct {
	at    time.Time
	fails int // how many in a row failed, this one included
}

// subTickSlack lets a tick that comes a moment early count as the full interval: waiting for the next
// one adds an hour, which doubles an hourly refresh.
const subTickSlack = 5 * time.Minute

// due reports whether a subscription refreshed every interval is to be asked at now. One that failed is
// asked again after an hour, then two, four and so on up to its interval: a provider that was down, or
// a router that was offline, for a minute otherwise kept a rotated password out for a day, or a week.
func (a subAttempt) due(now time.Time, every time.Duration) bool {
	if a.at.IsZero() {
		return true
	}
	if a.fails > 0 && a.fails < 9 { // 1 h << 7 is under the longest interval, a week
		if soon := time.Hour << (a.fails - 1); soon < every {
			every = soon
		}
	}
	return now.Sub(a.at) >= every-subTickSlack
}

// subRefreshTick is one tick of SubscriptionRefreshLoop.
func (s *Server) subRefreshTick(ctx context.Context, tried map[string]subAttempt, now time.Time) {
	c := s.config()
	if c.Demo { // must not touch host state / make network calls in demo mode
		return
	}
	on := map[string]bool{}
	for _, sub := range c.SubList() {
		if sub.RefreshHours <= 0 || sub.URL == "" {
			continue // refresh disabled or nothing to refresh
		}
		id := config.SubIDOf(sub)
		on[id] = true
		last := tried[id]
		if !last.due(now, time.Duration(sub.RefreshHours)*time.Hour) {
			continue
		}
		n, err := s.refreshSub(ctx, id)
		if err != nil {
			tried[id] = subAttempt{at: now, fails: last.fails + 1}
			log.Printf("subscription refresh (%s): %s", subLogName(sub), redactSubscriptionError(err.Error()))
			continue
		}
		tried[id] = subAttempt{at: now}
		log.Printf("subscription refresh (%s): +%d endpoints", subLogName(sub), n)
	}
	for id := range tried {
		if !on[id] {
			delete(tried, id)
		}
	}
}

// subLogName is how the log names a subscription: its name, else its ID (never its URL).
func subLogName(sub config.Subscription) string {
	if sub.Name != "" {
		return sub.Name
	}
	return config.SubIDOf(sub)
}

// handleSubAutoRefresh sets the subscription auto-refresh interval (hours; 0 = off,
// max 168 = one week). Same-origin-guarded (a panel action). Opt-in: it does not
// start refreshing until a positive interval is set and a URL has been imported.
func (s *Server) handleSubAutoRefresh(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Sub   string `json:"sub"` // "" = the first
		Hours *int   `json:"hours"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if body.Hours == nil || *body.Hours < 0 || *body.Hours > 168 {
		writeErr(w, http.StatusBadRequest, "hours must be between 0 (off) and 168 (one week)")
		return
	}
	url := ""
	if err := s.editSub(body.Sub, func(sub *config.Subscription) {
		sub.RefreshHours = *body.Hours
		url = sub.URL
	}); err != nil {
		writeSubEditErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"refresh_hours": *body.Hours,
		"configured":    url != "",
		"source":        redactSubscriptionSource(url),
	})
}

// handleSubRefreshNow re-fetches the stored subscription URL immediately ("refresh
// now") and reports how many new endpoints were added. Same-origin-guarded.
func (s *Server) handleSubRefreshNow(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Sub string `json:"sub"` // "" = the first
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	added, err := s.refreshSub(r.Context(), body.Sub)
	if errors.Is(err, errNoSuchSub) {
		writeErr(w, http.StatusNotFound, "no such subscription")
		return
	}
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
	c := s.config()
	st := &s.subStatus
	if sub := c.SubByID(body.Sub); sub != nil {
		st = s.subStatusFor(c, config.SubIDOf(*sub))
	}
	writeJSON(w, http.StatusOK, map[string]any{"added": added, "result": st.resultSnapshot()})
}

// handleSubOptions saves the subscription's include/exclude filter and whether a refresh removes the
// endpoints it dropped. A filter that does not compile is refused, so a refresh never meets one. The
// filter can be set before the first import (the preview applies it); prune absent keeps the removal
// setting as it is, so a filter saved before any subscription leaves the new import to turn removal
// on (config.Subscription.Prune).
func (s *Server) handleSubOptions(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Sub         string  `json:"sub"` // "" = the first
		Include     *string `json:"include"`
		Exclude     *string `json:"exclude"`
		MatchServer *bool   `json:"match_server"`
		Prune       *bool   `json:"prune"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	// What is left out stays as saved: {"prune":true} alone dropped the filter, and the next refresh
	// brought in every server it had kept out.
	next := config.Subscription{Include: strings.TrimSpace(sentOr(body.Include, "")), Exclude: strings.TrimSpace(sentOr(body.Exclude, ""))}
	if _, err := compileSubFilter(next); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	prune := false
	if err := s.editSub(body.Sub, func(sub *config.Subscription) {
		if body.Include != nil {
			sub.Include = next.Include
		}
		if body.Exclude != nil {
			sub.Exclude = next.Exclude
		}
		sub.MatchServer = sentOr(body.MatchServer, sub.MatchServer)
		next = *sub
		if body.Prune != nil {
			v := *body.Prune
			sub.Prune = &v
		}
		prune = sub.PruneOn()
	}); err != nil {
		writeSubEditErr(w, err)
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
		Sub   string  `json:"sub"`   // "" = the first
		Group *string `json:"group"` // "" = no group
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if body.Group == nil {
		writeErr(w, http.StatusBadRequest, `"group" must name a group, or be "" for none`)
		return
	}
	id := strings.TrimSpace(*body.Group)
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
	if err := s.editSub(body.Sub, func(sub *config.Subscription) { sub.TargetGroup = id }); err != nil {
		writeSubEditErr(w, err)
		return
	}
	added, err := s.addSubServersToGroup(body.Sub, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "the group was set, but its current servers could not be added: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"target_group": id, "added": added})
}

// addSubServersToGroup puts the servers subscription sub has now into group id, as a refresh puts the
// new ones there: a group fed by subscriptions A and B holds what A and B have, not only what they add
// after it was chosen. Only enabled servers join, and only a group that chooses by itself takes them
// (addToTargetGroup). Nothing is written when nothing joins.
func (s *Server) addSubServersToGroup(sub, id string) (int, error) {
	if id == "" {
		return 0, nil
	}
	c := s.config()
	st := c.SubByID(sub)
	if st == nil {
		return 0, nil
	}
	origin := subscriptionOrigin(st.URL)
	if origin == "" {
		return 0, nil
	}
	// Only what a refresh would keep: a server the subscription's own filter leaves out (stored
	// because removal is off) or an info entry must not join a group that picks by itself; it would
	// carry traffic the operator filtered out, and the next refresh would take it out again.
	filter, ferr := compileSubFilter(*st)
	var res subRefreshResult
	err := s.store.Reconcile(func(p *model.Profile) bool {
		var own []model.Endpoint
		for _, e := range p.Endpoints {
			if e.Origin != origin || subPlaceholder(e) || (subInfoCapable(e) && importer.InfoName(e.Name)) {
				continue
			}
			if ferr == nil && !filter.keep(e) {
				continue
			}
			own = append(own, e)
		}
		res = subRefreshResult{}
		addToTargetGroup(p, id, own, &res)
		return res.AddedToGroup > 0
	})
	if err != nil {
		return 0, err
	}
	return res.AddedToGroup, nil
}
