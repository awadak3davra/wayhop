package panelacme

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	duckDNSEndpoint = "https://www.duckdns.org/update"
	duckDNSSuffix   = ".duckdns.org"
	maxBody         = 4 << 10
)

// TestDuckDNSURL, set by tests or at build time (-ldflags -X), replaces the public DuckDNS update URL,
// so a run against a test authority needs no real name or token. Empty in releases.
var TestDuckDNSURL = ""

// DuckDNS publishes TXT records and addresses through the DuckDNS update API.
// DuckDNS holds a single TXT value per domain and answers it for every name
// under that domain, so challenges must be answered one at a time (Issuer
// does that).
type DuckDNS struct {
	label    string // value of the domains= parameter
	domain   string // label + ".duckdns.org"
	token    string
	endpoint string
	client   *http.Client
}

// NewDuckDNS returns a DuckDNS provider for domain ("<label>.duckdns.org" or
// "<x>.<label>.duckdns.org"). token is the account token (UUID shaped).
// A nil client means one with a 30s timeout; endpoint "" means the public
// DuckDNS update URL. Redirects are never followed, so the token cannot be
// carried to another host.
func NewDuckDNS(domain, token string, client *http.Client, endpoint string) (*DuckDNS, error) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	rest, ok := strings.CutSuffix(d, duckDNSSuffix)
	label := rest[strings.LastIndexByte(rest, '.')+1:]
	if !ok || !validLabel(label) {
		return nil, errors.New("panelacme: duckdns domain must look like <name>.duckdns.org")
	}
	if !validToken(token) {
		return nil, errors.New("panelacme: duckdns token must be 36 characters of hex digits and dashes")
	}
	if endpoint == "" {
		endpoint = cmp.Or(TestDuckDNSURL, duckDNSEndpoint)
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" {
		return nil, errors.New("panelacme: invalid duckdns endpoint")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &DuckDNS{label: label, domain: label + duckDNSSuffix, token: token, endpoint: endpoint, client: &c}, nil
}

// String names the domain without the token.
func (d *DuckDNS) String() string { return "duckdns(" + d.domain + ")" }

// GoString hides the token from %#v.
func (d *DuckDNS) GoString() string { return d.String() }

// SetTXT replaces the TXT value of the domain. fqdn must be the domain or a
// name under it.
func (d *DuckDNS) SetTXT(ctx context.Context, fqdn, value string) error {
	if err := d.checkName(fqdn); err != nil {
		return err
	}
	if value == "" {
		return errors.New("panelacme: empty TXT value")
	}
	return d.update(ctx, url.Values{"txt": {value}})
}

// ClearTXT removes the TXT value of the domain.
func (d *DuckDNS) ClearTXT(ctx context.Context, fqdn string) error {
	if err := d.checkName(fqdn); err != nil {
		return err
	}
	return d.update(ctx, url.Values{"txt": {"removed"}, "clear": {"true"}})
}

// SetAddress points the domain at ip (A record for IPv4, AAAA for IPv6).
func (d *DuckDNS) SetAddress(ctx context.Context, name string, ip net.IP) error {
	if err := d.checkName(name); err != nil {
		return err
	}
	switch {
	case ip.To4() != nil:
		return d.update(ctx, url.Values{"ip": {ip.To4().String()}})
	case len(ip) == net.IPv6len:
		return d.update(ctx, url.Values{"ipv6": {ip.String()}})
	}
	return errors.New("panelacme: duckdns needs an IPv4 or IPv6 address")
}

// ClearAddress removes the domain's address records (DuckDNS: clear=true without txt clears both).
func (d *DuckDNS) ClearAddress(ctx context.Context, name string) error {
	if err := d.checkName(name); err != nil {
		return err
	}
	return d.update(ctx, url.Values{"clear": {"true"}})
}

func (d *DuckDNS) checkName(name string) error {
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	if n != d.domain && !strings.HasSuffix(n, "."+d.domain) {
		return fmt.Errorf("panelacme: %q is outside %s", name, d.domain)
	}
	return nil
}

// update sends one update request. Errors never contain the request URL,
// because its query carries the token.
func (d *DuckDNS) update(ctx context.Context, q url.Values) error {
	q.Set("domains", d.label)
	q.Set("token", d.token)
	q.Set("verbose", "true")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.endpoint+"?"+q.Encode(), nil)
	if err != nil {
		return errors.New("panelacme: duckdns update: cannot build request")
	}
	resp, err := d.client.Do(req)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return fmt.Errorf("panelacme: duckdns update: %w", cerr)
		}
		return errors.New("panelacme: duckdns update: " + d.redact(err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	switch {
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("panelacme: duckdns update: HTTP %d", resp.StatusCode)
	case err != nil:
		return errors.New("panelacme: duckdns update: read answer: " + d.redact(err))
	case bytes.HasPrefix(body, []byte("OK")):
		return nil
	case bytes.HasPrefix(body, []byte("KO")):
		return errors.New("panelacme: duckdns update rejected (KO): check the domain and token")
	}
	return errors.New("panelacme: duckdns update: unexpected answer")
}

// redact drops the *url.Error wrapper (it embeds the full URL) and masks the
// token anywhere else in the message.
func (d *DuckDNS) redact(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return strings.ReplaceAll(err.Error(), d.token, "[token]")
}

func validLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// validToken accepts the UUID shape 8-4-4-4-12 of hex digits.
func validToken(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		dash := i == 8 || i == 13 || i == 18 || i == 23
		hex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if (dash && c != '-') || (!dash && !hex) {
			return false
		}
	}
	return true
}
