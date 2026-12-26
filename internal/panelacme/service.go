package panelacme

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// service.go is the client of the project's name service (nameservice/ in the repository, protocol
// v1): a router registers an Ed25519 key once and gets a random label, then publishes A records for
// its private LAN addresses (192-168-77-1.<label>.<zone>) and the DNS-01 value for a wildcard
// certificate *.<label>.<zone>. Every request after registration is signed; the service sees the key's
// public half, the private addresses and the challenge value, never the certificate or its key.

// DefaultNameService is the project's name service, set at build time (-ldflags -X) once it runs.
// Empty: there is none, and the panel does not offer the mode.
var DefaultNameService = ""

const (
	nameServiceDomain = "wayhop-names-v1"
	nameServiceMaxRes = 16 << 10
)

var (
	// ServiceLabelRe is a label the service issues.
	ServiceLabelRe = regexp.MustCompile(`^[a-z2-7]{12}$`)
	seedRe         = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// NewServiceSeed makes the router's key, as the base64url seed kept in config.json.
func NewServiceSeed() (string, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(seed), nil
}

// ServiceKey is the key of a seed from NewServiceSeed.
func ServiceKey(seed string) (ed25519.PrivateKey, error) {
	if !seedRe.MatchString(seed) {
		return nil, errors.New("the name service key is not a 32-byte base64url seed")
	}
	b, err := base64.RawURLEncoding.DecodeString(seed)
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("the name service key is not a 32-byte base64url seed")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// ServiceError is the service's refusal.
type ServiceError struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *ServiceError) Error() string {
	if e.Status == http.StatusNotFound && e.Code == "unknown_label" {
		return "name service: it no longer knows this router's name (unused for 180 days, or removed): switch HTTPS off and on to get a new one"
	}
	msg := e.Message
	if msg == "" {
		msg = e.Code
	}
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("name service: HTTP %d: %s", e.Status, msg)
}

// NameService is a registered router's client. Domain is "<label>.<zone>".
type NameService struct {
	URL    string
	Domain string
	Key    ed25519.PrivateKey
	Client *http.Client // nil: a client with a 60s timeout
	Now    func() time.Time
}

// Every signed request's ts is above the one before (the service refuses a replay). Kept for the
// process, not per client: the loop makes a client for each call, and two in one second would
// otherwise send the same ts.
var (
	serviceTSMu   sync.Mutex
	serviceLastTS int64
)

func nextServiceTS(now int64) int64 {
	serviceTSMu.Lock()
	defer serviceTSMu.Unlock()
	serviceLastTS = max(now, serviceLastTS+1)
	return serviceLastTS
}

// Register asks the service at baseURL for this key's label; the same key gets the same label again.
// It returns the router's domain, "<label>.<zone>".
func Register(ctx context.Context, client *http.Client, baseURL string, key ed25519.PrivateKey, now time.Time) (string, error) {
	pub := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	ts := now.Unix()
	sig := ed25519.Sign(key, []byte(nameServiceDomain+"\nregister\n"+pub+"\n"+strconv.FormatInt(ts, 10)))
	body, _ := json.Marshal(map[string]any{"pubkey": pub, "ts": ts, "sig": base64.RawURLEncoding.EncodeToString(sig)})
	var out struct {
		Label string `json:"label"`
		Zone  string `json:"zone"`
	}
	if err := serviceDo(ctx, client, http.MethodPost, strings.TrimSuffix(baseURL, "/")+"/v1/register", body, "", &out); err != nil {
		return "", err
	}
	if !ServiceLabelRe.MatchString(out.Label) || !serviceZoneOK(out.Zone) {
		return "", errors.New("name service: the answer has no valid label and zone")
	}
	return out.Label + "." + out.Zone, nil
}

// serviceZoneOK reports a plausible zone: lowercase DNS labels, at least two.
func serviceZoneOK(z string) bool {
	if len(z) > 200 || !strings.Contains(z, ".") {
		return false
	}
	for _, l := range strings.Split(z, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// Label is the first label of Domain.
func (n *NameService) Label() string {
	l, _, _ := strings.Cut(n.Domain, ".")
	return l
}

// SetTXT publishes the DNS-01 value; fqdn must be the label's challenge name.
func (n *NameService) SetTXT(ctx context.Context, fqdn, value string) error {
	if err := n.checkChallengeName(fqdn); err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{"value": value})
	return n.signed(ctx, http.MethodPut, "/v1/names/"+n.Label()+"/challenge", body, nil)
}

// ClearTXT removes the DNS-01 value.
func (n *NameService) ClearTXT(ctx context.Context, fqdn string) error {
	if err := n.checkChallengeName(fqdn); err != nil {
		return err
	}
	return n.signed(ctx, http.MethodDelete, "/v1/names/"+n.Label()+"/challenge", nil, nil)
}

func (n *NameService) checkChallengeName(fqdn string) error {
	if strings.TrimSuffix(strings.ToLower(fqdn), ".") != "_acme-challenge."+n.Domain {
		return fmt.Errorf("name service: %q is not this router's challenge name", fqdn)
	}
	return nil
}

// SetAddresses makes the label's address records exactly ips (IPv4, private); empty removes them all.
// It returns the names the service made.
func (n *NameService) SetAddresses(ctx context.Context, ips []net.IP) ([]string, error) {
	list := []string{}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil && v4.IsPrivate() {
			list = append(list, v4.String())
		}
	}
	body, _ := json.Marshal(map[string][]string{"addresses": list})
	var out struct {
		Names []string `json:"names"`
	}
	if err := n.signed(ctx, http.MethodPut, "/v1/names/"+n.Label()+"/addresses", body, &out); err != nil {
		return nil, err
	}
	return out.Names, nil
}

// Delete retires the label and every record of it.
func (n *NameService) Delete(ctx context.Context) error {
	return n.signed(ctx, http.MethodDelete, "/v1/names/"+n.Label(), nil, nil)
}

// signed sends one authenticated request.
func (n *NameService) signed(ctx context.Context, method, path string, body []byte, out any) error {
	if n.Key == nil || !ServiceLabelRe.MatchString(n.Label()) {
		return errors.New("name service: no key or label")
	}
	now := time.Now
	if n.Now != nil {
		now = n.Now
	}
	ts := nextServiceTS(now().Unix())
	sum := sha256.Sum256(body)
	msg := nameServiceDomain + "\n" + method + "\n" + path + "\n" + strconv.FormatInt(ts, 10) + "\n" + hex.EncodeToString(sum[:])
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(n.Key, []byte(msg)))
	head := "WayHop-Ed25519 label=" + n.Label() + ",ts=" + strconv.FormatInt(ts, 10) + ",sig=" + sig
	return serviceDo(ctx, n.Client, method, strings.TrimSuffix(n.URL, "/")+path, body, head, out)
}

func serviceDo(ctx context.Context, client *http.Client, method, url string, body []byte, auth string, out any) error {
	if !strings.HasPrefix(url, "https://") {
		return errors.New("name service: the address must be https")
	}
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	// A redirect would carry the signed request somewhere else.
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("name service: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, nameServiceMaxRes))
	if err != nil {
		return fmt.Errorf("name service: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &ServiceError{Status: resp.StatusCode}
		var eb struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &eb) == nil {
			e.Code, e.Message = eb.Error, eb.Message
			if len(e.Message) > 200 {
				e.Message = e.Message[:200]
			}
		}
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			e.RetryAfter = time.Duration(s) * time.Second
		}
		return e
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("name service: unreadable answer: %w", err)
	}
	return nil
}

// DashedName is ip's name under domain: 192.168.77.1 -> 192-168-77-1.<domain>.
func DashedName(ip net.IP, domain string) string {
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	return strings.ReplaceAll(v4.String(), ".", "-") + "." + domain
}
