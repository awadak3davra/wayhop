package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"wayhop/internal/config"
	"wayhop/internal/importer"
	"wayhop/internal/model"
)

// subscriptionOrigin is the Endpoint.Origin a subscription fetched from rawURL stamps on what it
// imports: "sub:" and the first 12 hex digits of the URL's SHA-256. A digest and not the URL, which
// usually carries the account's token and must not travel into a profile, a backup or the panel.
// "" for "" (pasted text has no source to refresh from, so what it imports is the operator's).
func subscriptionOrigin(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(rawURL))
	return "sub:" + hex.EncodeToString(sum[:6])
}

// maxSubFilterLen caps one include/exclude setting.
const maxSubFilterLen = 512

// subFilter is a subscription's compiled include/exclude setting (config.Subscription).
type subFilter struct {
	include, exclude subMatcher
	matchServer      bool
}

// subMatcher is one side of a filter: a regular expression, or substrings (already lowercased).
// Neither set matches nothing and means "not configured".
type subMatcher struct {
	re    *regexp.Regexp
	terms []string
}

func (m subMatcher) empty() bool { return m.re == nil && len(m.terms) == 0 }

func (m subMatcher) match(s string) bool {
	if m.re != nil {
		return m.re.MatchString(s)
	}
	ls := strings.ToLower(s)
	for _, t := range m.terms {
		if strings.Contains(ls, t) {
			return true
		}
	}
	return false
}

// subRegexForm is "/regexp/" with the flags a JavaScript literal may carry after it. QA-242: "/de/i",
// as guides write it, did not end in "/", so it was a substring filter for the literal text "/de/i":
// it matched no server's name, and as an include dropped every server at the next refresh.
var subRegexForm = regexp.MustCompile(`^/(.*)/([gimsuy]*)$`)

// parseSubMatcher reads "/regexp/" (case-insensitive, RE2; flags s and m apply, i is always on, g, u
// and y mean nothing for one name) or comma-separated substrings.
func parseSubMatcher(raw, what string) (subMatcher, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return subMatcher{}, nil
	}
	if len(raw) > maxSubFilterLen {
		return subMatcher{}, fmt.Errorf("%s: at most %d characters", what, maxSubFilterLen)
	}
	if f := subRegexForm.FindStringSubmatch(raw); f != nil {
		flags := "i"
		for _, c := range "sm" {
			if strings.ContainsRune(f[2], c) {
				flags += string(c)
			}
		}
		re, err := regexp.Compile("(?" + flags + ")" + f[1])
		if err != nil {
			return subMatcher{}, fmt.Errorf("%s: not a valid regular expression: %v", what, err)
		}
		return subMatcher{re: re}, nil
	}
	var m subMatcher
	for _, t := range strings.Split(raw, ",") {
		if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
			m.terms = append(m.terms, t)
		}
	}
	return m, nil
}

// compileSubFilter compiles a subscription's filter settings; an error names the bad one.
func compileSubFilter(sub config.Subscription) (subFilter, error) {
	inc, err := parseSubMatcher(sub.Include, "include")
	if err != nil {
		return subFilter{}, err
	}
	exc, err := parseSubMatcher(sub.Exclude, "exclude")
	if err != nil {
		return subFilter{}, err
	}
	return subFilter{include: inc, exclude: exc, matchServer: sub.MatchServer}, nil
}

// keep reports whether e passes the filter: matched by include (when set) and not by exclude.
func (f subFilter) keep(e model.Endpoint) bool {
	hit := func(m subMatcher) bool {
		return m.match(e.Name) || (f.matchServer && m.match(e.Server))
	}
	if !f.include.empty() && !hit(f.include) {
		return false
	}
	return f.exclude.empty() || !hit(f.exclude)
}

// subInfoNode reports an entry of a subscription's answer that cannot be a connection: providers put
// the traffic left or the expiry date into a subscription as a fake server ("0.0.0.0:1", a server
// named "120", the all-zero UUID) whose name is the message. Imported, it was an exit that never
// connects, and an urltest group holding it kept testing it. The importer refuses most of them
// already (no address); this catches the rest (port 0 or 1, loopback, a host that is no host name,
// the placeholder account, a name that is a status message) and those in a Clash or sing-box
// document. A realm connection has no host or port of its own and is never one.
func subInfoNode(e model.Endpoint) bool {
	return subPlaceholder(e) || (subInfoCapable(e) && importer.InfoName(e.Name))
}

// subPlaceholder is subInfoNode by address and account alone, without the name: what no connection
// can be, whoever stored it.
func subPlaceholder(e model.Endpoint) bool {
	if !subInfoCapable(e) {
		return false
	}
	if importer.PlaceholderServer(e.Server, e.Port) {
		return true
	}
	for _, k := range []string{"uuid", "password"} {
		if v, _ := e.Params[k].(string); importer.PlaceholderCredential(v) {
			return true
		}
	}
	return false
}

func subInfoCapable(e model.Endpoint) bool {
	return e.Engine != model.EngineExternal && !e.UsesRealm()
}

// subStoredReject reports a stored endpoint that a refresh of the subscription origin keeps out of
// the automatic groups (and, with removal on, removes like a dropped one).
//
// For one of this subscription's own (Origin == origin): one whose content the answer lists as an
// info entry or one the filter leaves out (rejected), a placeholder, or, while the answer no longer
// lists it as a server (present), one whose name is a status message. A name the operator gave a
// server the provider still lists decides nothing.
//
// For one with no origin (pasted, or stored before origins): only one whose content the answer lists
// and rejects. A local exit of the operator's looks like a placeholder (ByeDPI has no address, a SOCKS
// to 127.0.0.1:9050 is loopback) and has nothing to do with the subscription. Such an entry is only
// taken out of the automatic groups: it is adopted, and so removable, only as an info entry
// (subMergeExtra.infoKeys), never for what the filter says.
// byName is false when the answer's names are its servers' (subNamesAreServers).
func subStoredReject(e model.Endpoint, origin string, rejected, present map[string]bool, byName bool) bool {
	ck := importer.ContentKey(e)
	if origin == "" || e.Origin != origin {
		return e.Origin == "" && origin != "" && rejected[ck]
	}
	if rejected[ck] || subPlaceholder(e) {
		return true
	}
	return byName && !present[ck] && subInfoCapable(e) && importer.InfoName(e.Name)
}

// maxInfoLines and maxInfoLen cap what a provider's info entries can put into the panel.
const (
	maxInfoLines = 10
	maxInfoLen   = 120
)

// subInfoText is an info entry's message: its name, cleaned of control characters and capped.
func subInfoText(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			r = ' '
		}
		b.WriteRune(r)
	}
	s := strings.Join(strings.Fields(b.String()), " ")
	if utf8.RuneCountInString(s) > maxInfoLen {
		s = string([]rune(s)[:maxInfoLen]) + "…"
	}
	return s
}

// subSplit is what a subscription's entries come to once the info entries and the filter are applied.
type subSplit struct {
	keep     []model.Endpoint
	errs     []string // the parse errors left once those of info lines are taken out
	info     []string // the info entries' text, at most maxInfoLines
	infoN    int      // how many info entries there were
	filtered int      // entries the include/exclude setting left out
	// rejected holds the ContentKeys of the parsed entries left out as info entries or by the filter:
	// a stored endpoint with one of them is this subscription's entry that it no longer offers.
	rejected map[string]bool
	// infoKeys is the part of rejected left out as info entries, not by the filter.
	infoKeys map[string]bool
	// namesAreServers: most entries' names read as status messages (subNamesAreServers), so a name
	// decides nothing for this answer; only the address and account do.
	namesAreServers bool
}

// subNamesAreServers reports a subscription whose names match a status pattern for most entries
// whose address and account are real: a provider that ends every server's name with its channel
// ("Germany | t.me/provider") or a promotion. Those are its servers, not messages, and judging them by
// name took the whole subscription out of its automatic group. A real message is one or two entries,
// so three or more decide it whatever else the answer holds: a share of the answer flipped as the
// provider added untagged servers, and the tagged ones it had imported were then pruned as messages.
func subNamesAreServers(eps []model.Endpoint) bool {
	byName := 0
	for _, e := range eps {
		if subInfoCapable(e) && !subPlaceholder(e) && importer.InfoName(e.Name) {
			byName++
		}
	}
	return byName >= 3
}

// splitSubscription separates the provider's info entries from the parsed endpoints (eps) and parse
// errors (errs) of text, then applies the filter: an info entry is reported as one whatever the filter
// says. Most info lines never parse (no address), and were counted as lines "not imported" with a
// reason that named no line; their error is dropped here and their name shown instead.
func splitSubscription(text string, eps []model.Endpoint, errs []string, f subFilter) subSplit {
	var out subSplit
	seen := map[string]bool{}
	note := func(name string) {
		t := subInfoText(name)
		if t == "" {
			out.infoN++ // a message with no text is still not a server
			return
		}
		if seen[t] {
			return
		}
		seen[t] = true
		out.infoN++
		if len(out.info) < maxInfoLines {
			out.info = append(out.info, t)
		}
	}
	infoLine := map[string]bool{}
	for _, l := range importer.SubscriptionInfoLines(text) {
		note(l.Name)
		infoLine[fmt.Sprintf("line %d (", l.Line)] = true
	}
	for _, e := range errs {
		if i := strings.IndexByte(e, '('); i > 0 && infoLine[e[:i+1]] {
			continue
		}
		out.errs = append(out.errs, e)
	}
	out.rejected, out.infoKeys = map[string]bool{}, map[string]bool{}
	out.namesAreServers = subNamesAreServers(eps)
	for _, e := range eps {
		if subPlaceholder(e) || (!out.namesAreServers && subInfoNode(e)) {
			note(e.Name)
			out.rejected[importer.ContentKey(e)] = true
			out.infoKeys[importer.ContentKey(e)] = true
			continue
		}
		if !f.keep(e) {
			out.filtered++
			out.rejected[importer.ContentKey(e)] = true
			continue
		}
		out.keep = append(out.keep, e)
	}
	// An entry listed twice, once kept, is kept.
	for _, e := range out.keep {
		delete(out.rejected, importer.ContentKey(e))
		delete(out.infoKeys, importer.ContentKey(e))
	}
	return out
}

// endpointInUse names the first thing that refers to endpoint id, or "" when nothing does. Wider than
// the delete guards on purpose: a refresh removes an endpoint nobody asked it to, so ANY reference
// keeps it, also one a delete would quietly prune (a group with other members, a list with other
// tunnels) and those in the daemon config (component downloads, the bot, rule-set downloads).
func endpointInUse(p *model.Profile, c config.Config, id string) string {
	return endpointInUseOutside(p, c, id, "")
}

// endpointInUseOutside is endpointInUse that does not count membership of the group named: the
// subscription's own target group, whose members the refresh adds by itself (mergeSubscription).
func endpointInUseOutside(p *model.Profile, c config.Config, id, group string) string {
	return endpointInUseSkipping(p, c, id, func(g *model.Group) bool { return group != "" && g.ID == group })
}

// endpointInUseSkipping is endpointInUse that does not count membership of the groups skip names.
func endpointInUseSkipping(p *model.Profile, c config.Config, id string, skip func(*model.Group) bool) string {
	if id == "" {
		return ""
	}
	for i := range p.Groups {
		g := &p.Groups[i]
		if skip(g) {
			continue
		}
		for _, m := range g.Members {
			if m == id {
				return "group " + g.Name
			}
		}
	}
	for _, r := range p.Rules {
		if r.Outbound == id {
			return "rule " + r.ID
		}
	}
	for _, rl := range p.RoutingLists {
		if rl.Outbound == id || rl.DownloadVia == id {
			return "routing list " + rl.Name
		}
		for _, cand := range rl.Candidates {
			if cand == id {
				return "routing list " + rl.Name
			}
		}
	}
	if p.DNS != nil {
		for _, ds := range p.DNS.Servers {
			if ds.Detour == id || strings.TrimSpace(ds.Endpoint) == id {
				return "DNS server " + ds.Tag
			}
		}
	}
	for _, e := range p.Endpoints {
		if e.ID != id && e.Carrier != nil {
			for _, path := range e.Carrier.Paths {
				if path == id {
					return "carrier of " + e.Name
				}
			}
		}
	}
	switch id {
	case c.Updater.DownloadVia:
		return "component downloads"
	case c.Telegram.Via:
		return "Telegram bot"
	case c.RuleSetDetour:
		return "rule-set downloads"
	}
	return ""
}
