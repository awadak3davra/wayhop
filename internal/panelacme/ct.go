package panelacme

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ct.go reads the Certificate Transparency logs for the panel's name through crt.sh's public search,
// so a certificate someone else obtained for it (whoever controls the name's DNS can) is seen. Every
// publicly trusted certificate is logged; WayHop compares what it finds with the ones it obtained.

// CTSearchURL is crt.sh's search; a variable for tests.
var CTSearchURL = "https://crt.sh/"

// CTEntry is one logged certificate.
type CTEntry struct {
	Serial    string    `json:"serial"` // lowercase hex, no leading zeros
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Issuer    string    `json:"issuer"`
	Names     string    `json:"names"`
}

// The answer is read one certificate at a time and what is kept is bounded: crt.sh is somebody else's
// server, and a router may have 60 MB free. A name's own history is a few KB.
const (
	ctMaxBody    = 1 << 20
	ctMaxEntries = 500
)

// CTCertificates lists the certificates logged for query that start at since or later: a name, or
// "%.<domain>" for every name under domain (a wildcard certificate included). Expired ones count too: a
// certificate good for six days can be issued, used and gone between two weekly looks.
func CTCertificates(ctx context.Context, client *http.Client, query string, since time.Time) ([]CTEntry, error) {
	if client == nil {
		client = &http.Client{Timeout: 90 * time.Second}
	}
	u := CTSearchURL + "?" + url.Values{"q": {query}, "output": {"json"}, "deduplicate": {"Y"}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	// A redirect could send the router's request to an address of its own network.
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("CT search: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("CT search: HTTP %d", resp.StatusCode)
	}
	body := &io.LimitedReader{R: resp.Body, N: ctMaxBody}
	dec := json.NewDecoder(body)
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return nil, errors.New("CT search: unreadable answer")
	}
	var out []CTEntry
	for dec.More() && len(out) < ctMaxEntries {
		var r struct {
			Serial    string `json:"serial_number"`
			NotBefore string `json:"not_before"`
			NotAfter  string `json:"not_after"`
			Issuer    string `json:"issuer_name"`
			Names     string `json:"name_value"`
		}
		if err := dec.Decode(&r); err != nil {
			if body.N <= 0 { // cut at the limit: what came before it is whole
				break
			}
			return nil, fmt.Errorf("CT search: unreadable answer: %w", err)
		}
		e := CTEntry{Serial: NormalSerial(r.Serial), Issuer: clip(r.Issuer, 200), Names: clip(strings.ReplaceAll(r.Names, "\n", " "), 300)}
		e.NotBefore, _ = parseCTTime(r.NotBefore)
		e.NotAfter, _ = parseCTTime(r.NotAfter)
		if e.Serial != "" && len(e.Serial) <= 64 && !e.NotBefore.Before(since) {
			out = append(out, e)
		}
	}
	return out, nil
}

// NormalSerial is a serial as lowercase hex without separators or leading zeros.
func NormalSerial(s string) string {
	s = strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(s))
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return ""
		}
	}
	t := strings.TrimLeft(s, "0")
	if t == "" && s != "" {
		t = "0"
	}
	return t
}

func parseCTTime(s string) (time.Time, error) {
	for _, layout := range []string{"2006-01-02T15:04:05", time.RFC3339, "2006-01-02T15:04:05.999"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("bad time %q", s)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
