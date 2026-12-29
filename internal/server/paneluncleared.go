package server

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"wayhop/internal/config"
)

// panelUnclearedFile keeps, in tls/ for the owner only, the names whose public record still has to lose
// this router's address. The record was cleared at the next round, and when that failed (no internet, the
// provider down) and WayHop restarted before a later one, nothing remembered it: a private address stayed
// in public DNS for good.
const panelUnclearedFile = "uncleared-names.json"

// panelUnclearedMax is how many of them are kept, panelUnclearedFor how long one is tried: a name deleted
// at the provider is refused for ever, and its token has no business on the router after that.
const (
	panelUnclearedMax = 5
	panelUnclearedFor = 30 * 24 * time.Hour
)

// panelUncleared is a setting that published an address and was switched off or renamed since.
type panelUncleared struct {
	config.PanelACME
	Since int64 `json:"since"`
}

// panelNameLeft notes that cur's published address is to be cleared, when next does not keep it.
func (s *Server) panelNameLeft(cur, next *config.PanelTLS) {
	if cur == nil || cur.ACME == nil || !panelPublishes(*cur.ACME) || cur.ACME.Token == "" || cur.ACME.Token == config.RedactedMark ||
		panelKeepsName(next, *cur.ACME) {
		return
	}
	p := s.panelACMEState()
	p.unclearedMu.Lock()
	defer p.unclearedMu.Unlock()
	list := slices.DeleteFunc(s.panelUnclearedNames(), func(u panelUncleared) bool { return sameUncleared(u.PanelACME, *cur.ACME) })
	list = append(list, panelUncleared{*cur.ACME, p.clock().Unix()})
	s.keepUncleared(list[max(0, len(list)-panelUnclearedMax):])
}

// panelKeepsName reports whether t publishes an address under a's name.
func panelKeepsName(t *config.PanelTLS, a config.PanelACME) bool {
	return t != nil && t.ACME != nil && panelPublishes(*t.ACME) && sameUncleared(*t.ACME, a)
}

func sameUncleared(a, b config.PanelACME) bool {
	return a.Provider == b.Provider && a.Domain == b.Domain
}

// panelUnclearedNames is the names still to be cleared, read from the disk once. The caller holds unclearedMu.
func (s *Server) panelUnclearedNames() []panelUncleared {
	p := s.panelACMEState()
	if dir := s.panelTLSDir(); !p.unclearedRead && dir != "" {
		b, err := os.ReadFile(filepath.Join(dir, panelUnclearedFile))
		if err == nil {
			err = json.Unmarshal(b, &p.uncleared)
		}
		if err != nil && !os.IsNotExist(err) {
			log.Printf("panel HTTPS: %s was not read: %v", panelUnclearedFile, err)
		}
	}
	p.unclearedRead = true
	return slices.Clone(p.uncleared)
}

// keepUncleared makes list the names still to be cleared, here and on the disk. The caller holds unclearedMu.
func (s *Server) keepUncleared(list []panelUncleared) {
	s.panelACMEState().uncleared = list
	dir := s.panelTLSDir()
	if dir == "" {
		return
	}
	path := filepath.Join(dir, panelUnclearedFile)
	if len(list) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			log.Printf("panel HTTPS: %v", err)
		}
		return
	}
	b, err := json.Marshal(list)
	if err == nil {
		err = os.MkdirAll(dir, 0o700)
	}
	if err == nil {
		err = writeFileAtomic(path, b, 0o600)
	}
	if err != nil { // it is still tried until WayHop stops
		log.Printf("panel HTTPS: %s was not written: %v", panelUnclearedFile, err)
	}
}

func (s *Server) redateUncleared(u panelUncleared, since int64) {
	p := s.panelACMEState()
	p.unclearedMu.Lock()
	defer p.unclearedMu.Unlock()
	list := s.panelUnclearedNames()
	if i := slices.Index(list, u); i >= 0 {
		list[i].Since = since
		s.keepUncleared(list)
	}
}

// clearPanelAddresses clears the records that settings switched off or renamed had published.
func (s *Server) clearPanelAddresses(ctx context.Context) {
	p := s.panelACMEState()
	p.unclearedMu.Lock()
	list := s.panelUnclearedNames()
	p.unclearedMu.Unlock()
	for _, u := range list {
		// The setting that published may hold a token since replaced (made anew at duckdns.org because the
		// old one leaked): with it every try is refused, and the router's address stayed in public DNS.
		a, now := u.PanelACME, s.config().PanelTLS
		if now != nil && now.ACME != nil && sameUncleared(*now.ACME, a) && now.ACME.Token != "" && now.ACME.Token != config.RedactedMark {
			a.Token = now.ACME.Token
		}
		if !panelKeepsName(now, a) { // published again meanwhile: the record is wanted
			if err := p.publish(ctx, a, nil); err != nil {
				at := p.clock()
				if time.Unix(u.Since, 0).Before(throughputClockFloor) && !at.Before(throughputClockFloor) {
					// Left before the router's clock was set: its month begins now.
					s.redateUncleared(u, at.Unix())
					u.Since = at.Unix()
				}
				if at.Sub(time.Unix(u.Since, 0)) < panelUnclearedFor {
					log.Printf("panel HTTPS: the public address record of %s was not cleared: %v", u.Domain, err)
					continue // tried again next tick
				}
				log.Printf("panel HTTPS: the public address record of %s was not cleared in 30 days and is not tried any more; clear it at the provider: %v", u.Domain, err)
			}
			p.mu.Lock()
			if strings.HasPrefix(p.published, u.Domain+"=") {
				p.published = ""
			}
			p.mu.Unlock()
		}
		p.unclearedMu.Lock()
		s.keepUncleared(slices.DeleteFunc(s.panelUnclearedNames(), func(x panelUncleared) bool { return x == u }))
		p.unclearedMu.Unlock()
	}
}
