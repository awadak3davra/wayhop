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

// parseSubMatcher reads "/regexp/" (case-insensitive, RE2) or comma-separated substrings.
func parseSubMatcher(raw, what string) (subMatcher, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return subMatcher{}, nil
	}
	if len(raw) > maxSubFilterLen {
		return subMatcher{}, fmt.Errorf("%s: at most %d characters", what, maxSubFilterLen)
	}
	if len(raw) >= 2 && strings.HasPrefix(raw, "/") && strings.HasSuffix(raw, "/") {
		re, err := regexp.Compile("(?i)" + raw[1:len(raw)-1])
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

// subInfoNode reports an entry that cannot be a connection: providers put the traffic left or the
// expiry date into a subscription as a fake server ("0.0.0.0:1", a server named "120") whose name is
// the message. Imported, it was an exit that never connects, and an urltest group holding it kept
// testing it. The importer refuses most of them already (no address); this catches the rest (port 1,
// loopback) and those in a Clash or sing-box document. A realm connection has no host or port of its
// own and is never one.
func subInfoNode(e model.Endpoint) bool {
	if e.Engine == model.EngineExternal || e.UsesRealm() {
		return false
	}
	return importer.PlaceholderServer(e.Server, e.Port)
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
	for _, e := range eps {
		if subInfoNode(e) {
			note(e.Name)
			continue
		}
		if !f.keep(e) {
			out.filtered++
			continue
		}
		out.keep = append(out.keep, e)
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
	if id == "" {
		return ""
	}
	for _, g := range p.Groups {
		if group != "" && g.ID == group {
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
