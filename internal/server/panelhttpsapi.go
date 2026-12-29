package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/panelacme"
)

// panelhttpsapi.go is Settings' view of the panel's HTTPS: what certificate is in service, and the
// switch for one WayHop obtains itself (panelacmeloop.go). A certificate configured by hand in
// config.json (cert and key files) is shown and left alone.

// panelTLSView is GET /api/panel/tls. The provider token is never sent back, only whether one is stored.
type panelTLSView struct {
	// Mode: "off"; "own", a certificate added in Settings (panelowncert.go); "files", one named in
	// config.json by hand; "acme", one WayHop obtains.
	Mode       string    `json:"mode"`
	Provider   string    `json:"provider,omitempty"`
	Domain     string    `json:"domain,omitempty"`
	TokenSet   bool      `json:"token_set,omitempty"`
	PublishLAN bool      `json:"publish_lan,omitempty"`
	Names      []string  `json:"names,omitempty"`
	IPs        []string  `json:"ips,omitempty"` // the certificate's IP addresses
	NotAfter   time.Time `json:"not_after,omitzero"`
	// Covers is which of the panel's own addresses (wayhop.lan, the router's LAN addresses) the
	// certificate in service is valid for; LAN is those LAN addresses, for "covers none of".
	Covers    []string `json:"covers,omitempty"`
	LAN       []string `json:"lan,omitempty"`
	LocalName string   `json:"local_name,omitempty"`
	// AppleRefuses is why Apple's devices do not accept the operator's certificate (panelAppleRefuses).
	AppleRefuses []string        `json:"apple_refuses,omitempty"`
	Renewal      panelACMEStatus `json:"renewal"`
	// ServiceAvailable: the name service can be switched on (this build knows one, or config.json
	// names one).
	ServiceAvailable bool `json:"service_available,omitempty"`
	// Problem is why browsers are not sent to HTTPS though a certificate is set: "unreadable" (its files
	// cannot be used, ProblemDetail says why), "expired", "expiring" (within a day) or "not_yet". Or
	// "not_reloaded": the files changed and cannot be used, and the certificate loaded before stays
	// in service until WayHop restarts.
	Problem       string `json:"problem,omitempty"`
	ProblemDetail string `json:"problem_detail,omitempty"`
	// PlainURL is the panel's plain address, for a page that came over HTTPS when no certificate is in
	// service any more (switched off, removed, another name): its next connection would fail.
	PlainURL string `json:"plain_url,omitempty"`
	// CT is the last check of the Certificate Transparency logs for the name (panelct.go).
	CT *panelCT `json:"ct,omitempty"`
}

// panelServiceURL is the name service this router would use: the one config.json names (a
// self-hosted one, set by hand), else the build's. "": none.
func panelServiceURL(cur *config.PanelTLS) string {
	if cur != nil && cur.ACME != nil && cur.ACME.Provider == config.PanelACMEService && cur.ACME.Service != "" {
		return cur.ACME.Service
	}
	return panelacme.DefaultNameService
}

func (s *Server) handleGetPanelTLS(w http.ResponseWriter, r *http.Request) {
	cfg := s.config()
	v := panelTLSView{Mode: "off", ServiceAvailable: panelServiceURL(cfg.PanelTLS) != ""}
	if t := cfg.PanelTLS; t != nil {
		switch {
		case t.ACME != nil:
			v.Mode, v.Provider, v.Domain, v.PublishLAN = "acme", t.ACME.Provider, t.ACME.Domain, t.ACME.PublishLAN
			v.TokenSet = t.ACME.Token != "" && t.ACME.Token != config.RedactedMark
			v.LocalName = panelLocalName
			v.Renewal = s.panelACMEStatus()
			if ct := s.panelCTStatus(); ct.domain == t.ACME.Domain && (!ct.Checked.IsZero() || ct.Error != "") {
				v.CT = &ct
			}
		case t.Cert != "":
			v.Mode = "files"
			if c, k := s.panelOwnPaths(); panelIsOwn(t, c, k) {
				v.Mode = "own"
			}
			if err := s.loadPanelFiles(); err != nil {
				v.Problem, v.ProblemDetail = "unreadable", err.Error()
			}
		}
	}
	if pc := s.currentPanelCert(); pc == nil {
		v.PlainURL = panelPlainURL(r, cfg.Listen)
	} else {
		v.Names = pc.Names()
		if leaf := pc.Leaf(); leaf != nil {
			v.NotAfter, v.Problem = leaf.NotAfter, panelDateProblem(leaf, time.Now())
			for _, ip := range leaf.IPAddresses {
				v.IPs = append(v.IPs, ip.String())
			}
			if v.Mode == "own" || v.Mode == "files" {
				lan := panelLANAddrs(systemPanelIfaces())
				v.Covers, v.AppleRefuses = panelCovers(leaf, lan), panelAppleRefuses(leaf)
				if why := pc.NotReloaded(); why != "" && !s.panelCopyWaits() {
					v.Problem, v.ProblemDetail = "not_reloaded", why
				}
				for _, ip := range lan {
					v.LAN = append(v.LAN, ip.String())
				}
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, v)
}

// panelDateProblem is the Problem of a certificate the panel does not offer for its dates (panelHTTPSTarget).
func panelDateProblem(leaf *x509.Certificate, now time.Time) string {
	switch {
	case now.Before(leaf.NotBefore):
		return "not_yet"
	case !now.Before(leaf.NotAfter):
		return "expired"
	case leaf.NotAfter.Sub(now) < panelCertMinLeft:
		return "expiring"
	}
	return ""
}

// panelPlainURL is the plain address of the panel for a request that came over TLS: the router's address
// it came to, at the port of listen. "" over plain HTTP, or where that address does not answer.
func panelPlainURL(r *http.Request, listen string) string {
	ip := localIP(r)
	host, port, err := net.SplitHostPort(listen)
	if r.TLS == nil || ip == nil || ip.IsLinkLocalUnicast() || err != nil || port == "" {
		return ""
	}
	if own := net.ParseIP(host); host != "" && !own.IsUnspecified() && !own.Equal(ip) {
		return ""
	}
	return "http://" + net.JoinHostPort(ip.String(), port)
}

// panelTLSRequest is PUT /api/panel/tls: a provider switches WayHop's own certificate on, "" off.
// An empty token keeps the stored one (the form never receives it back). What is left out stays as
// saved: a body with no provider in it switched HTTPS off and forgot the name and the token.
type panelTLSRequest struct {
	Provider   *string `json:"provider"`
	Domain     *string `json:"domain"`
	Token      string  `json:"token"`
	PublishLAN *bool   `json:"publish_lan"`
}

// panelTLSNoProvider refuses a body that names no provider where there is none to keep.
const panelTLSNoProvider = `say which provider: {"provider": "duckdns", "domain": "…", "token": "…"} switches HTTPS on, {"provider": ""} switches it off`

// duckName completes a DuckDNS name: its site lists "myhome" alone, and a browser's address bar gives
// "https://myhome.duckdns.org/".
func duckName(v string) string {
	v = strings.TrimSpace(v)
	if _, rest, ok := strings.Cut(v, "://"); ok {
		v = rest
	}
	if i := strings.IndexAny(v, ":/"); i >= 0 {
		v = v[:i]
	}
	if v != "" && !strings.Contains(v, ".") {
		v += ".duckdns.org"
	}
	return v
}

func (s *Server) handlePutPanelTLS(w http.ResponseWriter, r *http.Request) {
	var req panelTLSRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if writeBodyTooLarge(w, err, "the request") {
			return
		}
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	req.Token = strings.TrimSpace(req.Token)
	provider := sentOr(req.Provider, "")
	if req.Domain != nil && provider != config.PanelACMEService {
		*req.Domain = duckName(*req.Domain)
	}

	// The name service: the router keeps its key and label; the first switch-on registers them (a
	// network call, made before the lock). The service's address is never taken from the request.
	var service *config.PanelACME
	if cur := s.config().PanelTLS; provider == config.PanelACMEService && (cur == nil || cur.ACME != nil || cur.Cert == "") {
		a, status, err := s.panelServiceRegistration(r.Context())
		if err != nil {
			writeErr(w, status, err.Error())
			return
		}
		service = a
	}

	ownCert, ownKey := s.panelOwnPaths()
	s.cfgMu.Lock()
	cur := s.cfg.PanelTLS
	if cur != nil && cur.ACME == nil && cur.Cert != "" {
		s.cfgMu.Unlock()
		if panelIsOwn(cur, ownCert, ownKey) {
			writeErr(w, http.StatusConflict, "Remove your own certificate first.")
			return
		}
		writeErr(w, http.StatusConflict, "this router serves a certificate set by hand in config.json (panel_tls cert and key): change it there")
		return
	}
	var saved config.PanelACME
	if cur != nil && cur.ACME != nil && (req.Provider == nil || cur.ACME.Provider == provider) {
		saved = *cur.ACME
	}
	if req.Provider == nil {
		// The name service gives its name itself: nothing of it is set here.
		if saved.Provider == "" || saved.Provider == config.PanelACMEService {
			s.cfgMu.Unlock()
			writeErr(w, http.StatusBadRequest, panelTLSNoProvider)
			return
		}
		provider = saved.Provider
	}
	var next *config.PanelTLS
	if provider != "" {
		a := &config.PanelACME{Provider: provider, Token: req.Token, PublishLAN: sentOr(req.PublishLAN, saved.PublishLAN),
			Domain: strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sentOr(req.Domain, saved.Domain)), "."))}
		if service != nil {
			a = service
		} else if a.Token == "" {
			a.Token = saved.Token
		}
		next = &config.PanelTLS{ACME: a}
		if cur != nil {
			next.Listen = cur.Listen
		}
		if err := next.Validate(s.cfg); err != nil {
			s.cfgMu.Unlock()
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if a.Token == config.RedactedMark {
			s.cfgMu.Unlock()
			writeErr(w, http.StatusBadRequest, "enter the DNS provider token: this router does not have it")
			return
		}
	}
	prevDomain := ""
	if cur != nil && cur.ACME != nil {
		prevDomain = cur.ACME.Domain
	}
	s.cfg.PanelTLS = next
	if err := s.cfg.Save(); err != nil {
		s.cfg.PanelTLS = cur
		s.cfgMu.Unlock()
		writeErr(w, http.StatusInternalServerError, "the setting could not be saved: "+err.Error())
		return
	}
	s.cfgMu.Unlock()
	// Off, or another name: the certificate in service is not for what is asked any more. Off leaves
	// the panel on plain HTTP; a new name is served once obtained, and plain HTTP works meanwhile.
	if next == nil || prevDomain != "" && prevDomain != next.ACME.Domain {
		s.SetPanelCert(nil)
	}
	p := s.panelACMEState()
	// Addresses this setting published go when publishing is switched off or the name changes.
	s.panelNameLeft(cur, next)
	// Not forced: a certificate for this name already on disk goes back into service without a new
	// order (switching off and on again must not spend Let's Encrypt's five-per-week duplicate limit).
	// The backoff is reset, so a corrected token is tried at once.
	p.resetBackoff(cur == nil || cur.ACME == nil || next == nil || !samePanelACME(*cur.ACME, *next.ACME))
	s.KickPanelACME(false)
	s.handleGetPanelTLS(w, r)
}

// panelServiceFile keeps the router's name service key, label and address in tls/ beside the
// certificate, so switching HTTPS off and on again keeps the same name (config.json forgets the
// setting when it is switched off).
const panelServiceFile = "name-service.json"

// panelManualRenewMinAge is how old the certificate in service must be before a manual renewal
// (Settings' button, POST /api/panel/tls/renew) replaces it.
const panelManualRenewMinAge = 72 * time.Hour

// panelServiceRegistration is the name service setting to switch on. The router's key is the one in
// config.json, else the one kept in tls/, else a new one; it is registered every time (the service
// gives a known key its label again, and a label it retired a new one). The status is the HTTP
// answer for a failure.
func (s *Server) panelServiceRegistration(ctx context.Context) (*config.PanelACME, int, error) {
	cur := s.config().PanelTLS
	url := panelServiceURL(cur)
	if url == "" {
		return nil, http.StatusConflict, errors.New("this build of WayHop knows no name service")
	}
	seed := ""
	if cur != nil && cur.ACME != nil && cur.ACME.Provider == config.PanelACMEService && cur.ACME.Service == url {
		seed = cur.ACME.Token
	}
	path := ""
	if dir := s.panelTLSDir(); dir != "" {
		path = filepath.Join(dir, panelServiceFile)
	}
	if _, err := panelacme.ServiceKey(seed); err != nil && path != "" {
		var kept config.PanelACME
		if b, err := os.ReadFile(path); err == nil && json.Unmarshal(b, &kept) == nil && kept.Service == url {
			seed = kept.Token
		}
	}
	if _, err := panelacme.ServiceKey(seed); err != nil {
		if seed, err = panelacme.NewServiceSeed(); err != nil {
			return nil, http.StatusInternalServerError, err
		}
	}
	key, err := panelacme.ServiceKey(seed)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	domain, err := s.panelACMEState().register(ctx, url, key)
	if err != nil {
		var se *panelacme.ServiceError
		if errors.As(err, &se) && se.Status == http.StatusTooManyRequests {
			return nil, http.StatusTooManyRequests, errors.New("the name service takes no new routers right now: try again later")
		}
		return nil, http.StatusBadGateway, fmt.Errorf("the name service could not register this router: %w", err)
	}
	a := &config.PanelACME{Provider: config.PanelACMEService, Domain: domain, Token: seed, Service: url}
	if path != "" {
		b, _ := json.Marshal(a)
		err := os.MkdirAll(filepath.Dir(path), 0o700)
		if err == nil {
			err = writeFileAtomic(path, b, 0o600)
		}
		if err != nil {
			log.Printf("panel HTTPS: the name service key was not kept in %s: %v", path, err)
		}
	}
	return a, 0, nil
}

// handleRenewPanelTLS is POST /api/panel/tls/renew: try now, whatever the schedule and the backoff,
// unless the certificate in service is a few days old and not due.
func (s *Server) handleRenewPanelTLS(w http.ResponseWriter, r *http.Request) {
	cfg := s.config()
	if cfg.PanelTLS == nil || cfg.PanelTLS.ACME == nil {
		writeErr(w, http.StatusConflict, "WayHop does not obtain this panel's certificate itself")
		return
	}
	// A certificate for this name obtained in the last days is not replaced on a click: Let's Encrypt
	// issues five per week for one set of names, and a renewal that is due needs no click.
	p := s.panelACMEState()
	if panelTooNewToRenew(s.currentPanelCert().Leaf(), panelCertName(*cfg.PanelTLS.ACME), p.clock()) {
		writeErr(w, http.StatusTooManyRequests, "the certificate in service was obtained less than three days ago: it is renewed when due")
		return
	}
	// One is being obtained already: that is what the click asks for. Queued, it would try again the moment
	// that one failed, and Let's Encrypt allows five failed checks an hour.
	p.mu.Lock()
	working := p.working
	p.mu.Unlock()
	if !working {
		s.KickPanelACME(true)
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"started": true}) // the page reads every answer as JSON
}
