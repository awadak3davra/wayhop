package server

import (
	"io"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// listBody is a JSON rule-set of n names made as it is read; most is the largest piece the reader had room for.
type listBody struct {
	head, tail string
	n, most    int
	left       string
}

func (b *listBody) Read(p []byte) (int, error) {
	b.most = max(b.most, len(p))
	for len(b.left) < len(p) && b.n >= 0 {
		switch {
		case b.head != "":
			b.left, b.head = b.left+b.head, ""
		case b.n > 0:
			b.left += `"a-name-of-some-length.example",`
		default:
			b.left += `"last.example"` + b.tail
		}
		if b.head == "" {
			b.n--
		}
		if len(b.left) > 64<<10 {
			break
		}
	}
	if b.left == "" {
		return 0, io.EOF
	}
	n := copy(p, b.left)
	b.left = b.left[n:]
	return n, nil
}

// Review reads a list of tens of megabytes on a router with 256: no more of it is held than one name.
func TestAJSONListIsReadWithoutHoldingIt(t *testing.T) {
	for name, c := range map[string]struct {
		body *listBody
		want bool
	}{
		"names":               {&listBody{head: `{"version":3,"rules":[{"domain_suffix":[`, tail: `]}]}`, n: 100000}, false},
		"names, then a range": {&listBody{head: `{"rules":[{"domain":[`, tail: `]},{"ip_cidr":"192.0.2.0/24"}],"version":3}`, n: 100000}, true},
		"another key first":   {&listBody{head: `{"note":[[`, tail: `],{"a":{"rules":1}}],"rules":[{"ip_cidr":["192.0.2.0/24"]}]}`, n: 100000}, true},
	} {
		got, err := sourceTakesEveryName(c.body)
		if err != nil || got != c.want {
			t.Errorf("%s: %v, %v", name, got, err)
		}
		if c.body.most > 256<<10 {
			t.Errorf("%s: %d bytes of the list held at once", name, c.body.most)
		}
	}
	for body, want := range map[string]bool{
		`{"rules":[{"type":"default","ip_cidr":["192.0.2.0/24"],"domain":[]}]}`:      true,
		`{"rules":[{"invert":false,"ip_cidr":["192.0.2.0/24"]}]}`:                    true,
		`{"rules":[{"invert":true,"ip_cidr":["192.0.2.0/24"]}]}`:                     false,
		`{"rules":[{"ip_cidr":["192.0.2.0/24"],"domain_suffix":"in.example"}]}`:      false,
		`{"rules":[{"ip_cidr":["192.0.2.0/24"],"port":[443]}]}`:                      false,
		`{"rules":[{"ip_cidr":[]},{"type":"logical","rules":[{"ip_cidr":["::"]}]}]}`: false,
		`{"version":3}`: false,
	} {
		if got, err := sourceTakesEveryName(strings.NewReader(body)); err != nil || got != want {
			t.Errorf("%s: %v, %v", body, got, err)
		}
	}
	for _, body := range []string{``, `[]`, `{"rules":{}}`, `{"rules":[1]}`, `{"rules":[{"ip_cidr":["192.0.2.0/24"`} {
		if got, err := sourceTakesEveryName(strings.NewReader(body)); err == nil || got {
			t.Errorf("%q: %v, %v", body, got, err)
		}
	}
}

// What dnsmasq answers itself on a stock OpenWrt is not lost: reverse lookups (boguspriv), names without a dot
// (domainneeded) and the category of the home's own names.
func TestDNSReview_LocalLoopLeavesTheHomesNames(t *testing.T) {
	for _, c := range []struct {
		name string
		rule model.DNSRule
		want string
	}{
		{"reverse zones", model.DNSRule{DomainSuffix: []string{"168.192.in-addr.arpa", ".ip6.arpa"}}, ""},
		{"a name without a dot", model.DNSRule{Domain: []string{"nas"}}, ""},
		{"private names", model.DNSRule{GeoSite: []string{"private"}}, ""},
		{"a whole top-level domain", model.DNSRule{DomainSuffix: []string{"example"}}, "example"},
		{"another category", model.DNSRule{GeoSite: []string{"private", "netflix"}}, "netflix"},
	} {
		s, cfg := dnsReviewServer(t, "127.0.0.1", dnsForwardLines(true, ""))
		c.rule.ID, c.rule.Server = "r", "router"
		prof := &model.Profile{DNS: &model.DNSSettings{Enabled: true, ServeClients: true, Servers: []model.DNSServer{reviewDoH, reviewLocal}, Rules: []model.DNSRule{c.rule}, Final: "secure"}}
		if got := foundItems(t, s.dnsReviewFindings(cfg, prof, true), "dns.rule.local_loop"); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
