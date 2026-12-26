package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"wayhop/internal/config"
	"wayhop/internal/exporter"
	"wayhop/internal/importer"
)

// handleEndpointExport returns one endpoint's share link or .conf so the UI can
// show a QR / copy / download it.
func (s *Server) handleEndpointExport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	for _, e := range s.store.Profile().Endpoints {
		if e.ID == id {
			// A link that would be weaker than this connection (a pin it cannot carry, with
			// certificate checks off) is refused with the reason, not given without it.
			if why := exporter.Refusal(e); why != "" {
				writeErr(w, http.StatusUnprocessableEntity, why)
				return
			}
			res, ok := exporter.Export(e)
			if !ok {
				writeErr(w, http.StatusUnprocessableEntity, "this protocol has no shareable link or .conf")
				return
			}
			// The export is the endpoint's full share link / .conf — UUID, password,
			// reality keys, WireGuard private key. Keep it out of any browser/proxy cache,
			// matching the backup/config/job-snapshot exports.
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusOK, res)
			return
		}
	}
	writeErr(w, http.StatusNotFound, "endpoint not found")
}

// subscriptionTitle extracts a human display name from a fetched subscription's
// response headers, "" when none is offered. The clash / subconverter convention
// is a "Profile-Title" header whose value is base64 of the title (case variants
// like "profile-title" are folded by http.Header's canonicalization); some
// providers instead expose only a Content-Disposition filename. We honor both so
// an imported subscription gets the provider's own name instead of a generic one.
// Decoding (base64-or-raw + sanitization) is delegated to importer.DecodeProfileTitle.
func subscriptionTitle(h http.Header) string {
	if h == nil {
		return ""
	}
	if t := importer.DecodeProfileTitle(h.Get("Profile-Title")); t != "" {
		return t
	}
	// Fall back to a Content-Disposition filename, e.g.
	//   attachment; filename="My Servers.txt"  ->  "My Servers"
	if cd := h.Get("Content-Disposition"); cd != "" {
		if _, params, err := mime.ParseMediaType(cd); err == nil {
			name := params["filename"]
			if name == "" {
				name = params["filename*"] // RFC 5987 extended form (already decoded by mime)
			}
			// Drop a trailing extension (.txt/.yaml/…) — it's noise in a display name.
			if dot := strings.LastIndexByte(name, '.'); dot > 0 {
				name = name[:dot]
			}
			// A filename is plain text, never base64 — DecodeProfileTitle still
			// sanitizes it and won't base64-mangle a name that isn't valid base64.
			if t := importer.DecodeProfileTitle(name); t != "" {
				return t
			}
		}
	}
	return ""
}

const hiddenSubscriptionSource = "configured source (details hidden)"

// An apostrophe is a legal character of an address, so it does not end one: what stood after it, a
// token included, was left in the text.
var subscriptionURLPattern = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s\"<>]+`)

// redactSubscriptionSource returns a display-only provider identity. Subscription
// URLs routinely put the account credential in userinfo, a query parameter, or a
// bearer-like path segment, so the safe allow-list is deliberately small: scheme,
// hostname, and an explicit port. Everything after the authority is represented by
// an ellipsis instead of trying to guess which path or query names are sensitive.
//
// The stored URL remains untouched and is still used by refreshSubscriptionOnce.
func redactSubscriptionSource(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return hiddenSubscriptionSource
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return hiddenSubscriptionSource
	}
	host := u.Hostname()
	if port := u.Port(); port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") { // bracket an IPv6 literal
		host = "[" + host + "]"
	}
	return scheme + "://" + host + "/…"
}

// redactSubscriptionError keeps useful error context while removing every URL.
// Besides the provider's HTTP URL, parser errors can mention a credential-bearing
// vless:// / trojan:// line returned by that provider. No public status response or
// log message needs those credentials to explain that a refresh failed.
func redactSubscriptionError(raw string) string {
	return subscriptionURLPattern.ReplaceAllStringFunc(raw, func(found string) string {
		// Error formatting commonly puts punctuation immediately after a URL. Keep it
		// outside the replacement so the surrounding sentence remains readable.
		core := strings.TrimRight(found, ".,;:)]}'")
		suffix := found[len(core):]
		u, err := url.Parse(core)
		if err == nil {
			scheme := strings.ToLower(u.Scheme)
			if scheme == "http" || scheme == "https" {
				return redactSubscriptionSource(core) + suffix
			}
			if scheme != "" {
				return scheme + "://…" + suffix
			}
		}
		return "[source hidden]" + suffix
	})
}

// handleSubInfo returns only the imported subscription's public refresh state.
// The raw URL is intentionally absent: Source is a display-only scheme+host value,
// while refresh operations continue to read the full URL from the private config.
//
// ?sub=<id> picks the subscription ("" the first), and "subscriptions" lists every one with its
// refresh state, for the panel's picker.
func (s *Server) handleSubInfo(w http.ResponseWriter, r *http.Request) {
	c := s.config()
	want := r.URL.Query().Get("sub")
	subp := c.SubByID(want)
	// No subscription named and the first has no link: the first one that has one is shown. After a
	// backup restore the first can be waiting for its link while a later one got its own; showing the
	// empty first made Settings say "no imported subscription" and hid the one that works.
	if want == "" && subp != nil && subp.URL == "" {
		for i := range c.MoreSubscriptions {
			if c.MoreSubscriptions[i].URL != "" {
				subp = &c.MoreSubscriptions[i]
				break
			}
		}
	}
	if subp == nil {
		writeErr(w, http.StatusNotFound, "no such subscription")
		return
	}
	sub := *subp
	st := s.subStatusFor(c, config.SubIDOf(sub))
	last, added, errStr := st.snapshot()
	skipped, skippedWhy := st.skippedSnapshot()
	var lastUnix int64
	if !last.IsZero() {
		lastUnix = last.Unix()
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                config.SubIDOf(sub),
		"name":              sub.Name,
		"subscriptions":     s.subSummaries(c),
		"configured":        sub.URL != "",
		"source":            redactSubscriptionSource(sub.URL),
		"refresh_hours":     sub.RefreshHours,
		"last_refresh_unix": lastUnix, // 0 = never refreshed
		"last_added":        added,
		"last_error":        redactSubscriptionError(errStr), // "" = last attempt OK
		// Entries the last attempt did not import or stored disabled, and the first one's reason.
		"last_skipped":        skipped,
		"last_skipped_reason": skippedWhy,
		// The rest of the last attempt (removed, kept in use, filtered, the provider's info lines)
		// and the filter / removal settings the subscription card edits.
		"last_result":  st.resultSnapshot(),
		"include":      sub.Include,
		"exclude":      sub.Exclude,
		"match_server": sub.MatchServer,
		"prune":        sub.PruneOn(),
		// The group new servers of a refresh join by themselves ("" = off).
		"target_group": sub.TargetGroup,
	})
}

// subSummary is one subscription in the panel's picker.
type subSummary struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Source       string `json:"source"`
	Configured   bool   `json:"configured"`
	RefreshHours int    `json:"refresh_hours"`
	LastUnix     int64  `json:"last_refresh_unix"`
	LastError    string `json:"last_error"`
	Endpoints    int    `json:"endpoints"` // connections this subscription owns now
	// TargetGroup is the group its servers join by themselves ("" = none): the group dialog names the
	// subscriptions that feed it.
	TargetGroup string `json:"target_group,omitempty"`
	// Waiting is a subscription with no link yet that keeps an HWID of its own: one a backup restore
	// brought back (backup.go). The import dialog offers it as the target of a link.
	Waiting bool `json:"waiting,omitempty"`
}

// subSummaries lists every subscription with a URL, the first one always (it holds the settings a
// first import starts from), and the ones waiting for a link with their HWID.
func (s *Server) subSummaries(c config.Config) []subSummary {
	owned := map[string]int{}
	if s.store != nil {
		for _, e := range s.store.Profile().Endpoints {
			if e.Origin != "" {
				owned[e.Origin]++
			}
		}
	}
	out := []subSummary{}
	for i, sub := range c.SubList() {
		waiting := i > 0 && sub.URL == "" && sub.HWID != ""
		if i > 0 && sub.URL == "" && !waiting {
			continue
		}
		last, _, errStr := s.subStatusFor(c, config.SubIDOf(sub)).snapshot()
		var lastUnix int64
		if !last.IsZero() {
			lastUnix = last.Unix()
		}
		out = append(out, subSummary{ID: config.SubIDOf(sub), Name: sub.Name, Source: redactSubscriptionSource(sub.URL),
			Configured: sub.URL != "", RefreshHours: sub.RefreshHours, LastUnix: lastUnix,
			LastError: redactSubscriptionError(errStr), Endpoints: owned[subscriptionOrigin(sub.URL)],
			TargetGroup: sub.TargetGroup, Waiting: waiting})
	}
	return out
}

// newSubID is an unused ID for a subscription after the first.
func newSubID(c *config.Config) (string, error) {
	for range 8 {
		b := make([]byte, 3)
		if _, err := rand.Read(b); err != nil {
			return "", fmt.Errorf("subscription id: %w", err)
		}
		id := "sub-" + hex.EncodeToString(b)
		if c.SubByID(id) == nil {
			return id, nil
		}
	}
	return "", errors.New("subscription id: no free id")
}

// maxSubNameLen bounds a subscription's name.
const maxSubNameLen = 64

// cleanSubName is a name as stored: trimmed, control characters and marks that turn the writing direction
// dropped, at most maxSubNameLen runes.
func cleanSubName(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r >= 0x2028 && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return -1
		}
		return r
	}, strings.TrimSpace(v))
	if r := []rune(v); len(r) > maxSubNameLen {
		v = string(r[:maxSubNameLen])
	}
	return v
}

// handleSubRename sets a subscription's name: POST {"sub": id, "name": "..."}.
func (s *Server) handleSubRename(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Sub  string  `json:"sub"`
		Name *string `json:"name"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if body.Name == nil {
		writeErr(w, http.StatusBadRequest, `"name" must be the new name, or "" for none`)
		return
	}
	name := cleanSubName(*body.Name)
	err := s.editSub(body.Sub, func(sub *config.Subscription) { sub.Name = name })
	if err != nil {
		writeSubEditErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sub": body.Sub, "name": name})
}

// handleSubDelete forgets a subscription: its URL, settings and refresh state. Its connections stay
// (they are the operator's to delete in Connections); one another subscription lists is taken by
// that one on its next refresh. Deleting the first moves the next one into its place.
func (s *Server) handleSubDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.subStatus.run.Lock() // not while a refresh of it runs
	defer s.subStatus.run.Unlock()
	s.cfgMu.Lock()
	prevSub, prevMore := s.cfg.Subscription, append([]config.Subscription(nil), s.cfg.MoreSubscriptions...)
	primary := s.cfg.SubByID(id) == &s.cfg.Subscription
	if s.cfg.SubByID(id) == nil || !s.cfg.RemoveSub(id) {
		s.cfgMu.Unlock()
		writeErr(w, http.StatusNotFound, "no such subscription")
		return
	}
	err := s.cfg.Save()
	if err != nil {
		s.cfg.Subscription, s.cfg.MoreSubscriptions = prevSub, prevMore // keep memory == disk
	}
	next := config.SubIDOf(s.cfg.Subscription)
	s.cfgMu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "save failed: "+err.Error())
		return
	}
	s.subStatusMu.Lock()
	moved := s.subStatuses[next]
	delete(s.subStatuses, id)
	if primary {
		delete(s.subStatuses, next)
	}
	s.subStatusMu.Unlock()
	if primary {
		// The primary's status lives in s.subStatus: it is the promoted one's now (or none).
		s.subStatus.forget()
		s.subStatus.mu.Lock()
		if moved != nil {
			moved.mu.Lock()
			s.subStatus.last, s.subStatus.added, s.subStatus.err = moved.last, moved.added, moved.err
			s.subStatus.skipped, s.subStatus.skippedWhy, s.subStatus.res = moved.skipped, moved.skippedWhy, moved.res
			s.subStatus.present, s.subStatus.origin = moved.present, moved.origin
			moved.mu.Unlock()
		}
		s.subStatus.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": id})
}

// errSubMissing is an edit of a subscription ID that is not configured.
var errSubMissing = errors.New("no such subscription")

// editSub applies change to subscription id under cfgMu and saves; on a failed save the config is
// left as it was.
func (s *Server) editSub(id string, change func(*config.Subscription)) error {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	sub := s.cfg.SubByID(id)
	if sub == nil {
		return errSubMissing
	}
	prev := *sub
	change(sub)
	if err := s.cfg.Save(); err != nil {
		*sub = prev // keep memory == disk
		return fmt.Errorf("save failed: %w", err)
	}
	return nil
}

// writeSubEditErr answers an editSub failure.
func writeSubEditErr(w http.ResponseWriter, err error) {
	if errors.Is(err, errSubMissing) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

// subImportStoredID is the subscription whose stored HWID an import may reuse: the first for an
// import with no target, the named one, and for "new" the one already stored with that link (the
// import lands on it, subImportTargetLocked) or none.
func subImportStoredID(c *config.Config, target *string, rawURL string) string {
	switch {
	case target == nil:
		return ""
	case *target == "new":
		if sub := subWithURL(c, rawURL, ""); sub != nil {
			return config.SubIDOf(*sub)
		}
		return "new" // SubByID finds none
	}
	return *target
}

// subImportTargetProblem refuses, before anything is fetched, an import into a subscription that
// does not exist or one more than MaxSubscriptions.
func (s *Server) subImportTargetProblem(target *string, rawURL string) (int, string) {
	c := s.config()
	if target == nil {
		if other := subWithURL(&c, rawURL, config.SubIDOf(c.Subscription)); other != nil {
			return http.StatusConflict, subURLTakenMsg(*other)
		}
		return 0, ""
	}
	if *target != "new" {
		sub := c.SubByID(*target)
		if sub == nil {
			return http.StatusNotFound, "no such subscription"
		}
		if other := subWithURL(&c, rawURL, config.SubIDOf(*sub)); other != nil {
			return http.StatusConflict, subURLTakenMsg(*other)
		}
		return 0, ""
	}
	n := 0
	for _, sub := range c.SubList() {
		if sub.URL == rawURL {
			return 0, "" // that one is updated
		}
		if sub.URL != "" {
			n++
		}
	}
	if n >= config.MaxSubscriptions {
		return http.StatusBadRequest, fmt.Sprintf("this router keeps at most %d subscriptions; delete one in Settings first", config.MaxSubscriptions)
	}
	return 0, ""
}

// subWithURL returns the subscription other than the one with ID except that is stored with
// rawURL, or nil.
func subWithURL(c *config.Config, rawURL, except string) *config.Subscription {
	if rawURL == "" {
		return nil
	}
	for _, sub := range c.SubList() {
		if sub.URL == rawURL && config.SubIDOf(sub) != except {
			return &sub
		}
	}
	return nil
}

// subURLTakenMsg says which subscription already has the link, by name, never by URL.
func subURLTakenMsg(other config.Subscription) string {
	name := other.Name
	if name == "" {
		name = config.SubIDOf(other)
	}
	return fmt.Sprintf("this link is already the subscription %q; refresh that one instead", name)
}

// subImportTargetLocked returns the subscription a fetched URL is stored as (handleSubscription's
// Sub), creating one for "new", and whether it created one. Called under cfgMu.
func (s *Server) subImportTargetLocked(target *string, rawURL string) (*config.Subscription, bool, error) {
	c := s.cfg
	if target == nil {
		if other := subWithURL(c, rawURL, config.SubIDOf(c.Subscription)); other != nil {
			return nil, false, errors.New(subURLTakenMsg(*other))
		}
		return &c.Subscription, false, nil
	}
	if *target != "new" {
		sub := c.SubByID(*target)
		if sub == nil {
			return nil, false, errors.New("no such subscription")
		}
		// Two subscriptions on one URL share one origin, so each refresh would prune what the
		// other's filter let in.
		if other := subWithURL(c, rawURL, config.SubIDOf(*sub)); other != nil {
			return nil, false, errors.New(subURLTakenMsg(*other))
		}
		return sub, false, nil
	}
	for i := range c.MoreSubscriptions {
		if c.MoreSubscriptions[i].URL == rawURL {
			return &c.MoreSubscriptions[i], false, nil
		}
	}
	if c.Subscription.URL == "" || c.Subscription.URL == rawURL {
		return &c.Subscription, false, nil
	}
	if 1+len(c.MoreSubscriptions) >= config.MaxSubscriptions {
		return nil, false, fmt.Errorf("this router keeps at most %d subscriptions; delete one in Settings first", config.MaxSubscriptions)
	}
	id, err := newSubID(c)
	if err != nil {
		return nil, false, err
	}
	c.MoreSubscriptions = append(c.MoreSubscriptions, config.Subscription{ID: id})
	return &c.MoreSubscriptions[len(c.MoreSubscriptions)-1], true, nil
}
