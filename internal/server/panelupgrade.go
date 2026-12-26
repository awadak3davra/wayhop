package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// panelupgrade.go moves a browser from the panel's plain address to its HTTPS name, and only a
// browser that can actually use that name.
//
// No redirect is sent. A 301/308 is cached by the browser for good, so turning HTTPS off, a lapsed
// certificate or a reset router would leave people stuck on a dead address; and a redirect cannot know
// whether this device resolves the name (its DNS may not be the router's), trusts the certificate (an
// old TV without the root, a wrong clock) or reaches the address. Instead the page, loaded over plain
// HTTP, asks GET /api/panel/https where the panel's HTTPS address is, with a one-time nonce and the
// answer to expect, fetches https://<name>:<port>/api/panel/probe?n=<nonce>, and moves there only when
// that answer comes back: then the name led to this very router, over a certificate this browser
// accepted. The answer is a keyed hash of the nonce, not the nonce: the nonce travels to wherever the
// name leads, and a server there that owns the name (a certificate carrying a name the operator does
// not control, a lapsed domain) could echo it, but it cannot compute the answer. Anything else leaves
// the page where it is. Scripts, tokens and the router's own probes use /api/* and see no change.

const (
	panelNonceTTL = time.Minute
	panelNonceMax = 64
	// panelCertMinLeft is how long the certificate must still be valid for the panel to offer it: one
	// about to lapse would take the browser to an address that fails a day later.
	panelCertMinLeft = 24 * time.Hour
)

// panelNoncePerClient is how many live nonces one client holds: a browser needs one per page load,
// and a client asking in a loop then spends only its own share, not everyone's.
const panelNoncePerClient = 8

// panelNonces are the nonces handed out and not yet probed, with when and to whom.
type panelNonces struct {
	mu   sync.Mutex
	made map[string]panelNonce
	now  func() time.Time

	keyOnce sync.Once
	key     [32]byte // this process's probe key; see answer
}

// answer is what the probe returns for nonce v and what the plain page expects: an HMAC under a key
// that never leaves this process, so only this router can produce it.
func (n *panelNonces) answer(v string) string {
	n.keyOnce.Do(func() { _, _ = rand.Read(n.key[:]) })
	m := hmac.New(sha256.New, n.key[:])
	m.Write([]byte(v))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

type panelNonce struct {
	at     time.Time
	client string
}

// issue hands client (authFailureKey of its address) a new nonce.
func (n *panelNonces) issue(client string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	v := hex.EncodeToString(b[:])
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.clock()
	if n.made == nil {
		n.made = map[string]panelNonce{}
	}
	var oldest, oldestOwn string
	own := 0
	for k, e := range n.made {
		if now.Sub(e.at) >= panelNonceTTL {
			delete(n.made, k)
			continue
		}
		if oldest == "" || e.at.Before(n.made[oldest].at) {
			oldest = k
		}
		if e.client == client {
			own++
			if oldestOwn == "" || e.at.Before(n.made[oldestOwn].at) {
				oldestOwn = k
			}
		}
	}
	// Anyone on the LAN may ask, so the set is bounded: first by the asker's own share, then in all.
	switch {
	case own >= panelNoncePerClient:
		delete(n.made, oldestOwn)
	case len(n.made) >= panelNonceMax && oldest != "":
		delete(n.made, oldest)
	}
	n.made[v] = panelNonce{at: now, client: client}
	return v, nil
}

// take reports whether v was handed out and is still fresh, and spends it.
func (n *panelNonces) take(v string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.made[v]
	if !ok {
		return false
	}
	delete(n.made, v)
	return n.clock().Sub(e.at) < panelNonceTTL
}

func (n *panelNonces) clock() time.Time {
	if n.now != nil {
		return n.now()
	}
	return time.Now()
}

// panelHTTPSAnswer is GET /api/panel/https.
type panelHTTPSAnswer struct {
	URL    string `json:"url,omitempty"`    // https://<name>:<port>, empty when there is none to offer
	Nonce  string `json:"nonce,omitempty"`  // sent to /api/panel/probe on that address
	Answer string `json:"answer,omitempty"` // what that probe returns when the address is this router
}

// handlePanelHTTPS answers where this panel is served over HTTPS for the address the request came to.
// Public: the browser asks before anyone has signed in, and the answer names nothing the page's own
// address does not (the certificate and its names are public, in Certificate Transparency logs).
func (s *Server) handlePanelHTTPS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	target := ""
	// Over TLS already, or through a proxy on the router (KeenDNS, which has its own certificate):
	// nothing to move to.
	if r.TLS == nil && !viaRouterProxy(r) {
		target = panelHTTPSTarget(s.currentPanelCert(), r, time.Now())
	}
	if target == "" {
		writeJSON(w, http.StatusOK, panelHTTPSAnswer{})
		return
	}
	nonce, err := s.panelNonces.issue(authFailureKey(authClientIP(r)))
	if err != nil {
		writeJSON(w, http.StatusOK, panelHTTPSAnswer{})
		return
	}
	writeJSON(w, http.StatusOK, panelHTTPSAnswer{URL: target, Nonce: nonce, Answer: s.panelNonces.answer(nonce)})
}

// handlePanelProbe answers a nonce handed out by handlePanelHTTPS, once, over TLS only. It answers the
// page's own plain-HTTP origin (CORS) and no other.
func (s *Server) handlePanelProbe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", "Origin")
	if r.TLS == nil {
		http.NotFound(w, r)
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		if !s.panelPlainOrigin(origin, r) {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
	n := r.URL.Query().Get("n")
	if len(n) != 32 || !s.panelNonces.take(n) {
		writeJSON(w, http.StatusNotFound, map[string]string{"a": ""})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"a": s.panelNonces.answer(n)})
}

// panelPlainOrigin reports whether origin is this panel's own plain-HTTP page: http, the port this
// connection came in on, and a host the router answers to.
func (s *Server) panelPlainOrigin(origin string, r *http.Request) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.Path != "" {
		return false
	}
	port := u.Port()
	if port == "" {
		port = "80" // a browser leaves the default port out
	}
	if port != localPort(r) {
		return false
	}
	d := s.hostCheck
	if d == nil { // a handler called without Handler (tests)
		d = newHostDecider(s.allowedHosts, s.allowAnyHost)
	}
	return d.allow(u.Host)
}

// localPort is the port the request's connection arrived on, or "".
func localPort(r *http.Request) string {
	a, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if a == nil {
		return ""
	}
	_, p, err := net.SplitHostPort(a.String())
	if err != nil {
		return ""
	}
	return p
}

// localIP is the router's address the request's connection arrived on, or nil.
func localIP(r *http.Request) net.IP {
	a, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if a == nil {
		return nil
	}
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return nil
	}
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i]
	}
	return net.ParseIP(h)
}

// panelHTTPSTarget picks the HTTPS address a plain request should be offered, or "".
//
// The certificate must be in service and valid for at least panelCertMinLeft more. The name, in order:
// the request's own Host (a name or an address) when the certificate carries it; the address the
// connection came to, when the certificate carries that address (one from the operator's own CA);
// wayhop.lan, when carried; the name for the address the connection came to (a per-address name,
// 192-168-77-1.<label>.<zone>, carried exactly or under a wildcard), so a guest or a remote VPN client
// is sent to the address it can reach; then the certificate's first exact name.
// The port is the one the request came in on: that port answers TLS (splitlisten.go).
func panelHTTPSTarget(pc *PanelCert, r *http.Request, now time.Time) string {
	leaf := pc.Leaf()
	if leaf == nil || now.Before(leaf.NotBefore) || leaf.NotAfter.Sub(now) < panelCertMinLeft {
		return ""
	}
	port := localPort(r)
	if _, err := strconv.Atoi(port); err != nil {
		return ""
	}
	exact := pc.Names()
	var wild []string
	for _, n := range leaf.DNSNames {
		if n = strings.ToLower(strings.TrimSuffix(n, ".")); strings.HasPrefix(n, "*.") && !strings.Contains(n[2:], "*") {
			wild = append(wild, n[2:])
		}
	}
	name := ""
	h := normalizeHost(r.Host)
	if ip := net.ParseIP(h); ip == nil && h != "" && certCovers(exact, wild, h) {
		name = h
	} else if ip != nil && slices.ContainsFunc(leaf.IPAddresses, ip.Equal) {
		// A certificate of the operator's own CA may carry the router's addresses themselves.
		name = h
	}
	if name == "" {
		if ip := localIP(r); ip != nil && slices.ContainsFunc(leaf.IPAddresses, ip.Equal) {
			name = ip.String()
		}
	}
	if name == "" && slices.Contains(exact, panelLocalName) {
		name = panelLocalName
	}
	if name == "" {
		if label := dashedIP(localIP(r)); label != "" {
			for _, n := range exact {
				if strings.HasPrefix(n, label+".") {
					name = n
					break
				}
			}
			if name == "" && len(wild) > 0 {
				name = label + "." + wild[0]
			}
		}
	}
	if name == "" && len(exact) > 0 {
		name = exact[0]
	}
	if name == "" {
		return ""
	}
	return "https://" + net.JoinHostPort(name, port)
}

// certCovers reports whether a certificate with these exact names and wildcard bases is valid for host.
func certCovers(exact, wild []string, host string) bool {
	for _, n := range exact {
		if n == host {
			return true
		}
	}
	if i := strings.IndexByte(host, '.'); i > 0 {
		for _, w := range wild {
			if host[i+1:] == w {
				return true
			}
		}
	}
	return false
}

// dashedIP is an address written as one DNS label, the plex.direct way: 192.168.77.1 is "192-168-77-1",
// fd00::1 is "fd00--1". Only private addresses get one: a name is never offered for a public or WAN
// address. "" for anything else.
func dashedIP(ip net.IP) string {
	if ip == nil || !ip.IsPrivate() {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return strings.ReplaceAll(v4.String(), ".", "-")
	}
	return strings.ReplaceAll(ip.String(), ":", "-")
}
