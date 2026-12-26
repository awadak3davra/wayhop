package importer

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// One subscription answer must not cost the router its memory or hours of CPU: past a number of
// entries, lines or bytes of one entry the document is refused whole, in every format.
func TestHostileDocumentIsRefusedWhole(t *testing.T) {
	lines := "a://b\n" + strings.Repeat("x\n", maxEntries+1)
	for name, body := range map[string]string{
		"unreadable lines":  lines,
		"the same, base64":  base64.StdEncoding.EncodeToString([]byte(lines)),
		"line breaks":       "a://b" + strings.Repeat("\n", maxDocLines) + "a://b",
		"clash proxies":     "proxies:\n" + strings.Repeat(" - a\n", maxEntries+1),
		"clash inline list": "proxies: [{type: ss}" + strings.Repeat(",{}", maxEntries+1) + "]",
		"sing-box list":     `{"outbounds":[{}` + strings.Repeat(",{}", maxEntries+1) + `]}`,
		"sing-box two lists": `{"outbounds":[{}` + strings.Repeat(",{}", maxEntries/2+1) + `],"endpoints":[{}` +
			strings.Repeat(",{}", maxEntries/2+1) + `]}`,
		"surge lines": "[Proxy]\n" + strings.Repeat("a=ss\n", maxEntries+1),
	} {
		eps, errs := ParseSubscription(body)
		if len(eps) != 0 || len(errs) != 1 {
			t.Errorf("%s: %d endpoints, %d errors, want one refusal", name, len(eps), len(errs))
		}
	}
	if got := SubscriptionInfoLines(lines); got != nil {
		t.Errorf("info lines of a refused document: %d", len(got))
	}
}

// A list whose servers share one host and port differs only by credential; numbering their ids took
// the square of its length, minutes of CPU for a few megabytes.
func TestManyServersOnOneHostAreNumberedInLinearTime(t *testing.T) {
	var links, clash, sb strings.Builder
	clash.WriteString("proxies:\n")
	sb.WriteString(`{"outbounds":[{"type":"direct"}`)
	const n = maxEntries - 1
	for i := 0; i < n; i++ {
		fmt.Fprintf(&links, "trojan://p%d@example.com:443\n", i)
		fmt.Fprintf(&clash, " - {type: trojan, server: example.com, port: 443, password: p%d}\n", i)
		fmt.Fprintf(&sb, `,{"type":"trojan","server":"example.com","server_port":443,"password":"p%d"}`, i)
	}
	sb.WriteString("]}")
	for name, body := range map[string]string{"links": links.String(), "clash": clash.String(), "sing-box": sb.String()} {
		start := time.Now()
		eps, errs := ParseSubscription(body)
		if len(eps) != n || len(errs) != 0 {
			t.Fatalf("%s: %d endpoints, errors %v", name, len(eps), errs)
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s: %s for %d servers", name, d, n)
		}
		ids := map[string]bool{}
		for _, e := range eps {
			ids[e.ID] = true
		}
		if len(ids) != n || eps[0].ID != "trojan-example-com-443" || eps[1].ID != "trojan-example-com-443-2" || eps[n-1].ID != fmt.Sprintf("trojan-example-com-443-%d", n) {
			t.Errorf("%s: %d distinct ids, first %s, %s, last %s", name, len(ids), eps[0].ID, eps[1].ID, eps[n-1].ID)
		}
		if _, dupes := DedupeNew(nil, eps); dupes != 0 {
			t.Errorf("%s: %d duplicates", name, dupes)
		}
	}
}

// One entry too long is that entry's error; the others are imported. A group's member list may be long.
func TestOneOversizedEntryIsLeftOut(t *testing.T) {
	long := strings.Repeat("n", maxEntrySize)
	for name, body := range map[string]string{
		"link":         "trojan://a@example.com:443\ntrojan://b@example.com:444#" + long + "\n",
		"clash block":  "proxies:\n - type: trojan\n   server: example.com\n   port: 443\n   password: a\n - type: trojan\n   name: b\n   x: " + long + "\n",
		"clash flow":   "proxies:\n - {type: trojan, server: example.com, port: 443, password: a}\n - {name: " + long + "}\n",
		"clash inline": "proxies: [{type: trojan, server: example.com, port: 443, password: a}, {name: " + long + "}]",
		"sing-box": `{"outbounds":[{"type":"selector","outbounds":["` + long + `"]},{"type":"trojan","server":"example.com","server_port":443,"password":"a"},` +
			`{"type":"trojan","tag":"` + long + `"}]}`,
	} {
		eps, errs := ParseSubscription(body)
		if len(eps) != 1 || len(errs) != 1 || !strings.Contains(errs[0], "longer than") {
			t.Errorf("%s: %d endpoints, errors %.200v", name, len(eps), errs)
		}
	}
	// A list of one item a line stops growing; the rest of the proxy is still read.
	eps, errs := ParseSubscription("proxies:\n - type: trojan\n   server: example.com\n   port: 443\n   alpn:\n" + strings.Repeat("    - a\n", 4000) + "   password: a\n")
	if len(eps) != 1 || len(errs) != 0 || len(strings.Join(eps[0].TLS.ALPN, ",")) > maxListField+10 {
		t.Errorf("long alpn: %d endpoints, errors %v", len(eps), errs)
	}
	eps, _ = ParseSubscription("trojan://a@example.com:443#" + strings.Repeat("й", 1000))
	if len(eps) != 1 || eps[0].Name != strings.Repeat("й", maxNameRunes) {
		t.Errorf("long name: %+v", eps)
	}
}

// A name is stored the same way whatever format brought it: on one line, in one direction.
func TestNamesAreCleanInEveryFormat(t *testing.T) {
	const raw = "Home\nPaid\u202e gnp\u2066\u2028x \U0001F468\u200d\U0001F469"
	const want = "Home Paid gnp x \U0001F468\u200d\U0001F469"
	quoted := strings.ReplaceAll(raw, "\n", "\\n")
	for name, body := range map[string]string{
		"link":     "trojan://a@example.com:443#" + url.PathEscape(raw),
		"clash":    "proxies:\n - {type: trojan, server: example.com, port: 443, password: a, name: \"" + quoted + "\"}\n",
		"sing-box": `{"outbounds":[{"type":"trojan","server":"example.com","server_port":443,"password":"a","tag":"` + quoted + `"}]}`,
	} {
		eps, errs := ParseSubscription(body)
		if len(eps) != 1 || eps[0].Name != want {
			t.Errorf("%s: %+v %v, want %+q", name, eps, errs, want)
		}
	}
	if got := DecodeProfileTitle("My\u202e VPN"); got != "My VPN" {
		t.Errorf("title %+q", got)
	}
}
