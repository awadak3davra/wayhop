package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/importer"
	"wayhop/internal/warp"
)

// Cloudflare WARP as a ready-made exit (PLAN 4.2).
//
// POST /api/warp registers a WARP device once and keeps the registration (config.Warp); every later
// call reads that registration back, so making the connection again never makes another account.
// The answer is the connection, not saved: the panel saves it with POST /api/endpoints, as it does a
// pasted .conf, so the same checks and the same "this replaces ..." question apply.

const (
	warpEndpointID   = "cloudflare-warp"
	warpEndpointName = "Cloudflare WARP"
	warpProbeTimeout = 800 * time.Millisecond
)

type warpState struct {
	mu sync.Mutex // one registration at a time: two at once would make two accounts
	// client and probe replace Cloudflare and the handshakes in tests. nil = the real ones.
	client *warp.Client
	probe  func(ctx context.Context, p warp.Prober, hosts []string, ports []int) []warp.ProbeResult
}

func (s *Server) warpClient() *warp.Client {
	if s.warp.client != nil {
		return s.warp.client
	}
	return warp.NewClient()
}

type warpView struct {
	Registered bool   `json:"registered"`
	ID         string `json:"id,omitempty"` // its last characters: enough to tell two apart, not to use it
	Created    int64  `json:"created,omitempty"`
	Terms      string `json:"terms"`
}

func (s *Server) warpView() warpView {
	v := warpView{Terms: warp.TermsURL}
	if a := s.config().Warp; a != nil {
		v.Registered, v.Created = true, a.Created
		v.ID = a.ID
		if len(v.ID) > 6 {
			v.ID = "…" + v.ID[len(v.ID)-6:]
		}
	}
	return v
}

// handleWarp: GET /api/warp.
func (s *Server) handleWarp(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.warpView())
}

// saveWarp replaces the stored registration (nil forgets it) and saves the config.
func (s *Server) saveWarp(a *config.WarpAccount) error {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	old := s.cfg.Warp
	s.cfg.Warp = a
	if err := s.cfg.Save(); err != nil {
		s.cfg.Warp = old
		return err
	}
	return nil
}

// handleWarpCreate: POST /api/warp {"accept_terms": true, "awg": bool}.
func (s *Server) handleWarpCreate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store") // the answer carries the private key
	var body struct {
		AcceptTerms bool `json:"accept_terms"`
		AWG         bool `json:"awg"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !s.warp.mu.TryLock() {
		writeErr(w, http.StatusConflict, "a WARP registration is already under way")
		return
	}
	defer s.warp.mu.Unlock()
	cfg := s.config()
	if cfg.Demo {
		s.warpDemo(w, body.AWG)
		return
	}
	acct := cfg.Warp
	if acct == nil && !body.AcceptTerms {
		writeErr(w, http.StatusBadRequest, "registering accepts Cloudflare's terms: "+warp.TermsURL)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	client := s.warpClient()
	var dev warp.Device
	reused := false
	if acct != nil {
		d, err := client.Get(ctx, acct.ID, acct.Token)
		switch {
		case err == nil:
			dev, reused = d, true
		case errors.Is(err, warp.ErrGone):
			acct = nil // deleted at Cloudflare: a new one is the only way on, and replaces it here
		default:
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
	}
	if acct == nil {
		if !body.AcceptTerms {
			writeErr(w, http.StatusBadRequest, "the stored WARP registration is gone at Cloudflare; registering again accepts its terms: "+warp.TermsURL)
			return
		}
		priv, pub, err := warp.NewKey()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "no key could be made: "+err.Error())
			return
		}
		d, err := client.Register(ctx, pub)
		if err != nil {
			code := http.StatusBadGateway
			if errors.Is(err, warp.ErrRateLimited) {
				code = http.StatusTooManyRequests
			}
			writeErr(w, code, err.Error())
			return
		}
		acct = &config.WarpAccount{ID: d.ID, Token: d.Token, PrivateKey: priv, Created: time.Now().Unix()}
		// Saved before anything else can fail, so a later step that does never costs a second account.
		if err := s.saveWarp(acct); err != nil {
			writeErr(w, http.StatusInternalServerError, "registered at Cloudflare, but the registration could not be saved: "+err.Error())
			return
		}
		dev = d
	}

	hosts, ports := warpCandidates(dev)
	prober := warp.Prober{PrivateKey: acct.PrivateKey, PeerKey: dev.PeerKey, Timeout: warpProbeTimeout} // reserved zero: see warp.Prober
	probe := s.warp.probe
	if probe == nil {
		probe = func(ctx context.Context, p warp.Prober, hosts []string, ports []int) []warp.ProbeResult {
			return p.Probe(ctx, hosts, ports)
		}
	}
	results := probe(ctx, prober, hosts, ports)
	opts := warp.ConfOptions{AWG: body.AWG}
	answered := len(results) > 0 && results[0].OK
	if answered {
		opts.Endpoint = results[0].Addr
	}
	e, err := importer.Parse(warp.Conf(dev, acct.PrivateKey, opts))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "Cloudflare's answer does not make a connection: "+err.Error())
		return
	}
	e.ID, e.Name = warpEndpointID, warpEndpointName
	if len(results) > 12 {
		results = results[:12]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"endpoint": e, "reused": reused, "answered": answered, "probes": results, "warp": s.warpView(),
	})
}

// warpDemo answers as a registration would, without Cloudflare: documentation addresses and a key
// made now, never stored.
func (s *Server) warpDemo(w http.ResponseWriter, awg bool) {
	priv, _, err := warp.NewKey()
	_, peer, err2 := warp.NewKey()
	if err != nil || err2 != nil {
		writeErr(w, http.StatusInternalServerError, "no key could be made")
		return
	}
	dev := warp.Device{ID: "demo", AddrV4: "172.16.0.2", AddrV6: "2001:db8::2", PeerKey: peer, ClientID: [3]byte{1, 2, 3}, PeerV4: "192.0.2.10"}
	results := []warp.ProbeResult{{Addr: "192.0.2.10:2408", MS: 23, OK: true}, {Addr: "192.0.2.11:2408", MS: 41, OK: true}, {Addr: "192.0.2.12:2408"}}
	e, err := importer.Parse(warp.Conf(dev, priv, warp.ConfOptions{Endpoint: results[0].Addr, AWG: awg}))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	e.ID, e.Name = warpEndpointID, warpEndpointName
	writeJSON(w, http.StatusOK, map[string]any{"endpoint": e, "reused": false, "answered": true, "probes": results,
		"warp": warpView{Registered: true, ID: "…demo", Created: time.Now().Unix(), Terms: warp.TermsURL}})
}

// warpCandidates are the hosts and ports to try: the address the registration names first, then the
// known WARP addresses; its ports, or the API's default ones.
func warpCandidates(d warp.Device) ([]string, []int) {
	seen := map[string]bool{}
	var hosts []string
	add := func(h string) {
		if ip := net.ParseIP(h); ip != nil && ip.To4() != nil && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	add(d.PeerV4)
	for _, h := range warp.Candidates {
		add(h)
	}
	ports := d.Ports
	if len(ports) == 0 {
		if _, p, err := net.SplitHostPort(d.Host); err == nil {
			if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
				ports = append(ports, n)
			}
		}
		for _, p := range warp.DefaultPorts {
			if len(ports) == 0 || ports[0] != p {
				ports = append(ports, p)
			}
		}
	}
	return hosts, ports
}

// handleWarpDelete: DELETE /api/warp. Deletes the registration at Cloudflare and forgets it here.
// The connection made from it stays until it is deleted itself; it stops working.
func (s *Server) handleWarpDelete(w http.ResponseWriter, r *http.Request) {
	if !s.warp.mu.TryLock() {
		writeErr(w, http.StatusConflict, "a WARP registration is under way")
		return
	}
	defer s.warp.mu.Unlock()
	acct := s.config().Warp
	if acct == nil {
		writeJSON(w, http.StatusOK, s.warpView())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.warpClient().Delete(ctx, acct.ID, acct.Token); err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if err := s.saveWarp(nil); err != nil {
		writeErr(w, http.StatusInternalServerError, "deleted at Cloudflare, but the change could not be saved: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.warpView())
}
