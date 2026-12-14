package model

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The checks in this file are asked where a value is typed (the HTTP write handlers), for the values
// that write adds or changes, and never by Validate: a profile saved by an older build that holds such
// a value must still apply, so they refuse new input without making stored data unappliable.

// MinLinkMTU and MaxLinkMTU bound a WireGuard/AmneziaWG link MTU, as Validate has them.
const (
	MinLinkMTU = minMTU
	MaxLinkMTU = maxMTU
)

// CIDRSourceProblem says why a routing list's cidr_source cannot be fetched, or "" when it can. It
// asks what Validate asks (an http(s) URL or asn:N,N) and, for a URL, also that it parses and names
// a host: "https://bad host/x" has the right prefix and still fetches nothing.
func CIDRSourceProblem(s string) string {
	if s == "" {
		return ""
	}
	if !validCIDRSource(s) {
		return "must be an https:// or http:// address, or asn:N,N"
	}
	if strings.HasPrefix(s, "asn:") {
		return ""
	}
	return feedURLProblem(s)
}

// DomainSourceProblem is CIDRSourceProblem for a domain feed, which is fetched over HTTP(S) only.
func DomainSourceProblem(s string) string {
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "https://") && !strings.HasPrefix(s, "http://") {
		return "must be an https:// or http:// address"
	}
	return feedURLProblem(s)
}

func feedURLProblem(s string) string {
	if strings.IndexFunc(s, unicode.IsSpace) >= 0 {
		return "must be an address without spaces"
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "must be a full address with a host name, such as https://example.com/list.txt"
	}
	return ""
}

// PlausibleName reports whether s can be a DNS name a rule matches: labels of letters (any script, so
// an IDN name works as typed), digits, '-' and '_', none empty, none starting or ending with '-', the
// last one not all digits (that is an address, or a mistyped one). A trailing dot is allowed, and with
// leadingDot a leading one too (a suffix written as ".example.com"). Spaces, '*', '!' and every other
// character a name cannot hold make it false.
func PlausibleName(s string, leadingDot bool) bool {
	s = strings.TrimSuffix(s, ".")
	if leadingDot {
		s = strings.TrimPrefix(s, ".")
	}
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || utf8.RuneCountInString(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	return strings.IndexFunc(last, func(r rune) bool { return r < '0' || r > '9' }) >= 0
}

// BadManualEntry is the first of entries (a routing list's typed entries) that is neither an IP, an
// IP prefix, a comment nor a plausible name, or "" when there is none. A dotted number that is not an
// IPv4 address ("999.999.999.999") is refused rather than taken for a name, and so is a wildcard
// ("*.example.com"): the core would take it literally and match nothing.
func BadManualEntry(entries []string) string {
	for _, entry := range entries {
		e := strings.TrimSpace(entry)
		if e == "" || strings.HasPrefix(e, "#") {
			continue
		}
		if strings.Contains(e, "/") {
			if _, _, err := net.ParseCIDR(e); err != nil {
				return entry
			}
			continue
		}
		if net.ParseIP(e) != nil {
			continue
		}
		if !PlausibleName(e, true) {
			return entry
		}
	}
	return ""
}

// DedupManualEntries drops the entries that repeat an earlier one, compared trimmed and without case
// ("Example.com" repeats "example.com"). Blank and comment lines are kept as they are.
func DedupManualEntries(entries []string) []string {
	seen := make(map[string]bool, len(entries))
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e != "" && !strings.HasPrefix(e, "#") {
			if seen[e] {
				continue
			}
			seen[e] = true
		}
		out = append(out, entry)
	}
	return out
}

// dnsTypeNames are the DNS record type names the core reads in a rule's query_type.
var dnsTypeNames = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`A NS MD MF CNAME SOA MB MG MR NULL WKS PTR HINFO MINFO MX TXT RP
		AFSDB X25 ISDN RT NSAPPTR SIG KEY PX GPOS AAAA LOC NXT EID NIMLOC SRV ATMA NAPTR KX CERT DNAME
		OPT APL DS SSHFP IPSECKEY RRSIG NSEC DNSKEY DHCID NSEC3 NSEC3PARAM TLSA SMIMEA HIP NINFO RKEY
		TALINK CDS CDNSKEY OPENPGPKEY CSYNC ZONEMD SVCB HTTPS SPF UINFO UID GID UNSPEC NID L32 L64 LP
		EUI48 EUI64 URI CAA AVC AMTRELAY TKEY TSIG IXFR AXFR MAILB MAILA ANY TA DLV RESINFO`) {
		dnsTypeNames[n] = true
	}
}

// DNSQueryType reads one query_type entry: a known record type name (any case, returned upper case)
// or a number 0..65535. ok is false for anything else.
func DNSQueryType(s string) (norm string, ok bool) {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseUint(s, 10, 16); err == nil {
		return strconv.FormatUint(n, 10), true
	}
	if up := strings.ToUpper(s); dnsTypeNames[up] {
		return up, true
	}
	return "", false
}
