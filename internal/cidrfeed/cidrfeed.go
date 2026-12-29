// Package cidrfeed parses plain-text IP/CIDR feeds into normalized entries — the
// foundation of the RU/remote CIDR auto-refresh (so a routing list's kernel CIDRs can be
// sourced from a maintained feed instead of a hand-curated static list that rots). The
// fetch layer (HTTP feed URLs + RIPEstat ASN→prefix queries) and the refresh loop are
// later increments; ParseList is the format-independent core they all feed.
package cidrfeed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"

	"wayhop/internal/util"
)

// RIPEstatBase is the announced-prefixes endpoint the asn: source queries; the ASN number
// is appended. A package var so tests can point it at an httptest server.
var RIPEstatBase = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS"

// maxFeedBytes caps a single feed/RIPEstat response (DoS guard, mirrors the subscription
// fetcher); RIPEstat announced-prefixes for the biggest RU ASNs are well under this.
const maxFeedBytes = 8 << 20

// ParseList extracts IP/CIDR entries from a plain-text feed: one entry per line, with '#'
// or ';' starting a comment (whole-line or inline), surrounding whitespace ignored, and a
// trailing label after the CIDR tolerated ("1.2.3.0/24 SomeBank"). Bare IPs normalize to
// /32 (or /128); CIDRs are masked to their network address. Returns the normalized,
// de-duplicated entries in first-seen order plus the count of non-empty, non-comment lines
// that were NOT a valid IP/CIDR (for "fetched N, skipped M" reporting). Overlap-collapse
// and the v4/v6 split happen downstream (pbr.classifyCIDRs), so a feed mixing families and
// overlapping aggregates is fine here. It stops one past MaxCIDRs, which Fetch refuses.
func ParseList(text string) (cidrs []string, skipped int) {
	// Strip a leading UTF-8 BOM (U+FEFF) — common on feeds authored/exported on Windows. It is NOT
	// whitespace (unicode.IsSpace is false), so TrimSpace leaves it on the first token and normalize
	// then rejects the BOM-prefixed CIDR, silently dropping the first (often largest) prefix and
	// leaking its traffic to the WAN.
	text = strings.TrimPrefix(text, "\uFEFF")
	seen := map[string]bool{}
	for line := range strings.SplitSeq(text, "\n") { // not Split: 8 MiB of line breaks are 128 MiB of slice
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i] // strip inline / whole-line comment
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		tok := strings.Fields(line)[0] // tolerate "CIDR  label"
		norm, ok := NormalizeCIDR(tok)
		if !ok {
			skipped++
			continue
		}
		if !seen[norm] {
			seen[norm] = true
			if cidrs = append(cidrs, norm); len(cidrs) > MaxCIDRs {
				break
			}
		}
	}
	return cidrs, skipped
}

// ParseRIPEstat extracts the announced prefixes from a RIPEstat announced-prefixes JSON
// body (data.prefixes[].prefix), normalized + de-duplicated, plus a skipped-count for any
// malformed prefix. RIPEstat returns both v4 and v6; the v4/v6 split is left to
// pbr.classifyCIDRs downstream.
func ParseRIPEstat(body []byte) (cidrs []string, skipped int, err error) {
	var r struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, 0, fmt.Errorf("ripestat json: %w", err)
	}
	seen := map[string]bool{}
	for _, p := range r.Data.Prefixes {
		norm, ok := NormalizeCIDR(strings.TrimSpace(p.Prefix))
		if !ok {
			skipped++
			continue
		}
		if !seen[norm] {
			seen[norm] = true
			cidrs = append(cidrs, norm)
		}
	}
	return cidrs, skipped, nil
}

// Fetch retrieves and parses a CIDR source using the supplied client (the caller passes an
// SSRF-guarded one). source is either:
//
//	"https://…" / "http://…"  → a plain-text CIDR feed   (ParseList)
//	"asn:13238,47541,47764"   → RIPEstat announced-prefixes for each ASN (ParseRIPEstat),
//	                            merged + de-duplicated across ASNs
//
// Returns the normalized CIDRs + a skipped-count. The asn: path is ATOMIC: if any ASN
// fetch/parse fails the whole call errors (so the caller keeps its last-good set for ALL
// ASNs rather than shrinking a carve-out to a partial result).
func Fetch(ctx context.Context, client *http.Client, source string) (cidrs []string, skipped int, err error) {
	source = strings.TrimSpace(source)
	switch {
	case strings.HasPrefix(source, "asn:"):
		return fetchASNs(ctx, client, strings.TrimPrefix(source, "asn:"))
	case strings.HasPrefix(source, "https://"), strings.HasPrefix(source, "http://"):
		body, err := get(ctx, client, source)
		if err != nil {
			return nil, 0, err
		}
		c, s := ParseList(string(body))
		if len(c) > MaxCIDRs {
			return nil, s, errTooManyCIDRs
		}
		return c, s, nil
	default:
		return nil, 0, fmt.Errorf("unsupported cidr source %q (want https://… or asn:N,N)", source)
	}
}

func fetchASNs(ctx context.Context, client *http.Client, list string) (cidrs []string, skipped int, err error) {
	seen := map[string]bool{}
	n := 0
	for _, a := range strings.Split(list, ",") {
		a = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(a)), "AS")
		if a == "" {
			continue
		}
		if !isDigits(a) {
			return nil, 0, fmt.Errorf("invalid asn %q (want digits, optional AS prefix)", a)
		}
		body, err := get(ctx, client, RIPEstatBase+a)
		if err != nil {
			return nil, 0, fmt.Errorf("asn %s: %w", a, err)
		}
		c, s, err := ParseRIPEstat(body)
		if err != nil {
			return nil, 0, fmt.Errorf("asn %s: %w", a, err)
		}
		// RIPEstat can answer HTTP 200 with the real status in the JSON body (which ParseRIPEstat
		// doesn't surface), yielding zero prefixes. Treat that as an error rather than silently
		// contributing nothing — otherwise the documented all-or-nothing atomicity is broken and the
		// routing list under-fetches, leaking the traffic it was meant to steer.
		if len(c) == 0 {
			return nil, 0, fmt.Errorf("asn %s: no prefixes returned (RIPEstat error or empty result)", a)
		}
		skipped += s
		for _, x := range c {
			if !seen[x] {
				seen[x] = true
				cidrs = append(cidrs, x)
			}
		}
		if len(cidrs) > MaxCIDRs {
			return nil, 0, errTooManyCIDRs
		}
		n++
	}
	if n == 0 {
		return nil, 0, fmt.Errorf("no asns in %q", list)
	}
	return cidrs, skipped, nil
}

func get(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	return Body(ctx, client, url, maxFeedBytes)
}

// Body performs a GET capped at max bytes and returns the body, erroring on non-200. Its errors say
// whether the path matters (PathMatters).
func Body(ctx context.Context, client *http.Client, url string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "wayhop")
	resp, err := client.Do(req)
	if err != nil {
		return nil, &fetchError{error: err, silent: true}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("%s: status %s", url, resp.Status)
		switch resp.StatusCode {
		case http.StatusForbidden, http.StatusUnavailableForLegalReasons, http.StatusNetworkAuthenticationRequired:
			return nil, &fetchError{error: err}
		}
		return nil, err
	}
	// Read ONE byte past the cap so an oversized feed is DETECTED, not silently truncated. A plain
	// LimitReader stops at the cap with no error; for a line-oriented CIDR feed that yields a
	// non-empty-but-incomplete set the caller accepts as a complete refresh, dropping every CIDR past
	// the cap from the carve-out (a routing leak). Fail CLOSED so the caller keeps its last-good set.
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, &fetchError{error: err, silent: true} // cut off half way
	}
	if int64(len(body)) > max {
		return nil, fmt.Errorf("%s: feed exceeds %d bytes — refusing a truncated read", url, max)
	}
	// A captive portal or a mirror's error page answers 200 with HTML. Parsed as a list it yields the
	// odd address or name it happens to contain, and that one-entry "feed" replaced the last-good set.
	if LooksLikeHTML(resp.Header.Get("Content-Type"), body) {
		return nil, &fetchError{error: fmt.Errorf("%s: answered with an HTML page, not a list — keeping the last good one", url)}
	}
	return body, nil
}

// fetchError marks a failure that depends on where the request came from, so the same source may well
// answer over another path. silent: the source gave no answer at all.
type fetchError struct {
	error
	silent bool
}

func (e *fetchError) Unwrap() error { return e.error }

// PathMatters reports a fetch that failed for where it was made from, not for what the feed is: no
// answer (the name not found, no connection, TLS or a timeout, a transfer cut off), an answer refused to
// this address (403, 451, a captive portal's 511), or an HTML page in the list's place, which is what a
// provider's block page is. Any other status is the source's own word about the feed and is the same
// from everywhere, as is a list that is too long or holds nothing usable.
func PathMatters(err error) bool {
	var e *fetchError
	return errors.As(err, &e)
}

// NoAnswer is the part of PathMatters where the source did not answer at all, which holds for
// everything on that host.
func NoAnswer(err error) bool {
	var e *fetchError
	return errors.As(err, &e) && e.silent
}

// LooksLikeHTML reports an HTML answer: by its declared type, or by a body that opens with a tag.
func LooksLikeHTML(contentType string, body []byte) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "text/html") {
		return true
	}
	head := bytes.TrimLeft(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")), " \t\r\n")
	if len(head) > 0 && head[0] == '<' {
		lower := bytes.ToLower(head[:min(len(head), 64)])
		return bytes.HasPrefix(lower, []byte("<!doctype html")) || bytes.HasPrefix(lower, []byte("<html")) ||
			bytes.HasPrefix(lower, []byte("<head")) || bytes.HasPrefix(lower, []byte("<body")) ||
			bytes.HasPrefix(lower, []byte("<!--")) || bytes.HasPrefix(lower, []byte("<?xml"))
	}
	return false
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// NormalizeCIDR parses a token as a CIDR (masked to its network) or a bare IP (→ /32 or /128),
// returning the canonical string. ok=false for anything that is not a valid IP/CIDR. Exported for
// the routing-list importers, so an imported prefix is spelled the way a fed one is.
func NormalizeCIDR(s string) (string, bool) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", false
		}
		return p.Masked().String(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	bits := 32
	if a.Is6() {
		bits = 128
	}
	return netip.PrefixFrom(a, bits).String(), true
}

// The shortest prefixes a list may carry, per family. A shorter one is a large share of everything
// the family routes: an IPv4 /3 is an eighth of the space, and the IPv6 internet is 2000::/3, so an
// IPv6 /7 is a sixteenth of it. No feed of networks for one purpose means that, and one such line
// (the default route, two /1 halves) turns the list into a full tunnel or, sent direct, a full
// bypass. The lengths sit well short of real networks: the largest blocks a registry holds are an
// IPv4 /8 and an IPv6 /12, and a country feed merges blocks into aggregates as short as /6 (ipdeny's
// us-aggregated.zone carries six /6 and /7 prefixes, some 268M addresses), which a list for that
// country has to keep. The limit leaves room above those (a /4 is a sixteenth of the space, about
// what the US feed's aggregates add up to), while what it is for, the default route and its halves,
// is far below it. The routing-list importer refuses the same lengths: a pasted ip.list is the same
// kind of list.
const (
	MinPrefixBitsV4 = 4
	MinPrefixBitsV6 = 8
)

// Unmap4In6 returns a v4-mapped prefix (::ffff:a.b.c.d/n with n >= 96) as the IPv4 prefix it stands
// for, and any other prefix as it is. The kernel plane files a v4-mapped entry as IPv4 (see
// pbr.classifyCIDRs), so that is the form its breadth has to be judged in: ::ffff:0.0.0.0/96 is an
// IPv6 /96, and also 0.0.0.0/0.
func Unmap4In6(p netip.Prefix) netip.Prefix {
	if !p.Addr().Is4In6() || p.Bits() < 96 {
		return p
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
}

// TooBroad reports whether a prefix is shorter than a list may carry (MinPrefixBitsV4/V6), judged
// in the family the kernel plane files it under. The default route in any spelling is one.
func TooBroad(p netip.Prefix) bool {
	p = Unmap4In6(p)
	if p.Addr().Is4() {
		return p.Bits() < MinPrefixBitsV4
	}
	return p.Bits() < MinPrefixBitsV6
}

// Screen splits fetched entries into those a list may carry and those TooBroad refuses, both in
// their original order. A feed is fetched and staged with nobody reading its lines, and the
// review shows only a count, so one "/0" in it (a typo, or a body rewritten on the way) sent every
// destination through the list's exit and, on the ipset plane, which refuses a /0, failed every
// Apply until the list was switched off. The caller keeps the rest of the feed and names what was
// refused. An entry that is not a prefix at all is left in kept: its breadth is not this check's
// question.
func Screen(cidrs []string) (kept, refused []string) {
	kept = make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil && TooBroad(p.Masked()) {
			refused = append(refused, c)
			continue
		}
		kept = append(kept, c)
	}
	return kept, refused
}

// MaxCIDRs bounds an address feed. An entry costs the kernel little, but every one is also saved in the
// profile, on flash, and held in memory by whatever reads it: 8 MiB of short addresses are a million,
// and a daemon killed for memory over them would meet them again at every start. Country and block
// lists run from a few thousand to some 200,000.
const MaxCIDRs = 250000

var errTooManyCIDRs = fmt.Errorf("the feed has more than %d addresses, over what this router can carry", MaxCIDRs)

// MaxDomains bounds a domain feed. The limit is not about bandwidth: every domain becomes a dnsmasq
// directive the resolver holds in memory, so a feed's size lands on the router as resolver RSS and
// reload time — where a CIDR feed of the same coverage lands in a kernel hash set and costs almost
// nothing. Measured on the open feeds: a curated list is ~1.2k lines, a mid-size one ~81k, and a full
// registry dump 1.57M (28.8 MB). Refusing above this keeps the last-good cache and says why, rather
// than letting one paste take the resolver down.
const MaxDomains = 100000

// ParseDomains reads a plain-text domain feed: one name per line, `#`/`;`/`//` comments and blanks
// ignored. A name is read as DNS carries it (util.DNSName). A leading "*." or dot ("​.ua") is stripped — dnsmasq matches a name and its subdomains either way —
// and everything that is not a plain domain (an address, a URL, a line with spaces) is skipped and
// counted rather than passed through to the resolver config. It stops one past MaxDomains, which
// FetchDomains refuses.
func ParseDomains(text string) (domains []string, skipped int) {
	text = strings.TrimPrefix(text, "\uFEFF") // same BOM guard as ParseList
	seen := map[string]bool{}
	for line := range strings.SplitSeq(text, "\n") {
		s := strings.TrimSpace(line)
		if i := strings.IndexAny(s, "#;"); i >= 0 {
			s = strings.TrimSpace(s[:i])
		}
		if strings.HasPrefix(s, "//") {
			continue
		}
		if s == "" {
			continue
		}
		s = strings.TrimPrefix(strings.TrimPrefix(util.DNSName(s), "*."), ".")
		if !ValidDomain(s) {
			skipped++
			continue
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		if domains = append(domains, s); len(domains) > MaxDomains {
			break
		}
	}
	return domains, skipped
}

// ValidDomain accepts what the resolver plane can actually use as a match: labels of letters, digits
// and hyphens, at least two of them, no scheme, no path, no address. The name must already be
// lowercased. Exported for the routing-list importers, so a name read from another router's lists
// passes the same test as one read from a feed.
func ValidDomain(s string) bool {
	if len(s) == 0 || len(s) > 253 || strings.ContainsAny(s, " \t/:@") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	// A bare TLD list entry ("ua") is legitimate upstream but matches an entire zone here, so it is
	// only accepted when it was written as one (".ua" → "ua" has one label and was rejected above).
	return true
}

// FetchDomains fetches a plain-text domain feed. Same contract as Fetch: an https/http source only,
// bounded read, and a result the caller compares against the last-good cache before persisting.
func FetchDomains(ctx context.Context, client *http.Client, source string) (domains []string, skipped int, err error) {
	source = strings.TrimSpace(source)
	if !strings.HasPrefix(source, "https://") && !strings.HasPrefix(source, "http://") {
		return nil, 0, fmt.Errorf("unsupported domain source %q (want https://…)", source)
	}
	body, err := get(ctx, client, source)
	if err != nil {
		return nil, 0, err
	}
	d, s := ParseDomains(string(body))
	if len(d) > MaxDomains {
		return nil, s, fmt.Errorf("domain feed has more than the %d names this router can carry in its resolver — use the IP-list version of this feed instead", MaxDomains)
	}
	return d, s, nil
}
