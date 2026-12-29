package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/config"
	"wayhop/internal/panelacme"
	"wayhop/internal/platform"
	"wayhop/internal/updater"
)

// panelacmeloop.go keeps the panel's certificate current when WayHop obtains it itself
// (config.PanelTLS.ACME): a Let's Encrypt certificate through DNS-01, so no port of the router is
// opened to the internet. The loop also keeps the panel's names in the router's own DNS
// (panelhosts.go): the public name and wayhop.lan, at the router's LAN addresses.
//
// Renewal is due when a third of the certificate's lifetime is left (Let's Encrypt's own advice; it
// suits 90-day certificates as well as the shorter ones announced for 2027-2028), or earlier when the
// authority's renewal information (ARI, panelacme/ari.go) says so: a moment picked at random in its
// suggested window, which Let's Encrypt moves into the past for a certificate it is about to revoke.
// ARI only ever brings renewal forward; when it cannot be asked, the fixed schedule holds alone. A
// failed attempt is retried after an hour, doubling to a day, so a provider outage cannot run into
// Let's Encrypt's limits on failed validations. The certificate in service stays meanwhile.

const (
	panelACMECheck    = time.Hour
	panelAddrCheck    = time.Minute
	panelACMEFirstTry = time.Hour
	panelACMEMaxWait  = 24 * time.Hour
	// panelLocalName is the router-local name of the panel, answered by the router's own DNS only.
	panelLocalName = "wayhop.lan"
)

// panelACME is the loop's state, shown in Settings.
type panelACME struct {
	mu          sync.Mutex
	kick        chan bool // true: renew now, whatever the schedule
	lastAttempt time.Time
	lastError   string
	nextAttempt time.Time
	failures    int
	// early is when this process last renewed on the authority's window alone (panelRenewalNow).
	early time.Time
	// working: a certificate is being obtained right now; the page waits for it.
	working bool
	// stop ends that attempt: its setting was changed or switched off.
	stop  context.CancelFunc
	hosts *panelHosts
	// obtain gets a chain for names signed for certKey; a variable for tests (the real one is
	// panelacme over the network).
	obtain func(ctx context.Context, a config.PanelACME, accountKey, certKey crypto.Signer, names []string) ([]byte, error)
	// publish points a's public address records at ips, or clears them for none (PublishLAN, the name
	// service); a variable for tests.
	publish func(ctx context.Context, a config.PanelACME, ips []net.IP) error
	// published is the domain=address last published by this process.
	published string
	// uncleared is the names whose record is still to be cleared (paneluncleared.go), read from the disk
	// once (unclearedRead); unclearedMu guards both and the file.
	unclearedMu   sync.Mutex
	uncleared     []panelUncleared
	unclearedRead bool
	// ndm is the record in KeeneticOS's own resolver (panelndmhost.go), kept where keenetic says so.
	ndm      *panelNDMHost
	keenetic func() bool
	now      func() time.Time
	// The router's clock beside a steady one at the last round, and when a clock that was set last dropped a
	// wait (panelclock.go). steady is a variable for tests.
	steady       func() time.Duration
	markWall     time.Time
	markSteady   time.Duration
	clockRetried bool
	clockRetry   time.Duration
	// renewalInfo asks the authority for a certificate's renewal window (ARI); a variable for tests,
	// nil asks nothing. ari is what it answered for the certificate in service.
	renewalInfo func(ctx context.Context, leaf *x509.Certificate) (panelacme.RenewalWindow, error)
	ari         panelARI
	// register asks the name service at url for key's domain; a variable for tests.
	register func(ctx context.Context, url string, key ed25519.PrivateKey) (string, error)
	// ctSearch reads the CT logs (panelct.go); a variable for tests, nil checks nothing.
	ctSearch func(ctx context.Context, query string, since time.Time) ([]panelacme.CTEntry, error)
	ct       panelCT
}

func realRegister(ctx context.Context, url string, key ed25519.PrivateKey) (string, error) {
	return panelacme.Register(ctx, &http.Client{Timeout: 30 * time.Second}, url, key, time.Now())
}

// panelARI is the renewal window last read for one certificate and the moment picked in it.
type panelARI struct {
	serial     string
	start, end time.Time
	at         time.Time // renew from here; zero: no window
	next       time.Time // ask again from here
	err        string    // the last failure, logged once
}

// panelARINoInfo is how long a directory without renewal information is left before asking again.
const panelARINoInfo = 24 * time.Hour

func realRenewalInfo(ctx context.Context, leaf *x509.Certificate) (panelacme.RenewalWindow, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return panelacme.RenewalInfo(ctx, &http.Client{Timeout: 30 * time.Second}, "", leaf, time.Now())
}

// resetBackoff lets the next tick try at once: the operator just changed the setting (a corrected
// token must not wait out a day of backoff earned by the old one, and what was wrong with the old one
// is not news any more). changed: the setting orders otherwise than before, so an order under way is
// stopped; one for the same name and token goes on.
func (p *panelACME) resetBackoff(changed bool) {
	p.mu.Lock()
	p.failures, p.nextAttempt, p.lastError = 0, time.Time{}, ""
	if changed && p.stop != nil {
		p.stop()
	}
	p.mu.Unlock()
}

func (p *panelACME) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// panelACMEState returns the loop's state, made on first use.
func (s *Server) panelACMEState() *panelACME {
	s.panelACMEOnce.Do(func() {
		ndm := newPanelNDMHost(s.panelTLSDir)
		ndm.dnsmasq = newPanelDnsmasq(func(ctx context.Context) (func(), bool) {
			if !s.lockApply(ctx) {
				return nil, false
			}
			return s.applyMu.Unlock, true
		})
		s.panelACMEv = &panelACME{kick: make(chan bool, 1), hosts: newPanelHosts(), obtain: obtainPanelCert, publish: publishPanelAddress,
			ndm: ndm, keenetic: func() bool { return s.detectedPlatform() == platform.Keenetic && !s.config().Demo },
			renewalInfo: realRenewalInfo, register: realRegister, ctSearch: realCTSearch}
	})
	return s.panelACMEv
}

// panelOwnLocalNames is the names the router's DNS answers for an operator's certificate (added in
// Settings or named in config.json): wayhop.lan when it carries that name, else none. At start the
// loop can run before servePanelTLS puts the certificate in service, so the files decide then:
// reading "none" there took wayhop.lan out of the router's DNS (and saved KeeneticOS's
// configuration) on every restart and update, until the next round an hour later.
func (s *Server) panelOwnLocalNames(cfg *config.Config) []string {
	t := cfg.PanelTLS
	if t == nil || t.ACME != nil {
		return nil
	}
	pc := s.currentPanelCert()
	if pc == nil && t.Cert != "" {
		pc, _ = LoadPanelCert(t.Cert, t.Key)
	}
	if slices.Contains(pc.Names(), panelLocalName) {
		return []string{panelLocalName}
	}
	return nil
}

// KickPanelACME asks the loop to look again now; force renews whatever the schedule says, and takes the
// place of a plain wake-up still waiting in the queue.
func (s *Server) KickPanelACME(force bool) {
	p := s.panelACMEState()
	for {
		select {
		case p.kick <- force:
			return
		default:
		}
		if !force {
			return
		}
		select {
		case <-p.kick:
		default:
		}
	}
}

// PanelACMELoop runs for the daemon's life.
func (s *Server) PanelACMELoop(ctx context.Context) {
	p := s.panelACMEState()
	force := false
	for {
		at := panelAddrsNow()
		p.markClock()
		s.panelACMETick(ctx, force)
		var ok bool
		if force, ok = p.waitRound(ctx, at, panelAddrCheck); !ok {
			return
		}
	}
}

// waitRound waits for the next round: a kick (its force), the hour, a clock that was set, or LAN addresses
// other than at, the last round's. Without the last the panel's name led to the router's old address for up to an
// hour after a change of the LAN's, and nowhere when WayHop started before the LAN was up. A change
// counts when two looks in a row see it, so a bridge that blinks costs KeeneticOS no saved
// configuration. ok is false when ctx ends.
func (p *panelACME) waitRound(ctx context.Context, at string, every time.Duration) (force, ok bool) {
	hour := time.NewTimer(panelACMECheck)
	defer hour.Stop()
	look := time.NewTicker(every)
	defer look.Stop()
	last := at
	for {
		select {
		case <-ctx.Done():
			return false, false
		case force = <-p.kick:
			return force, true
		case <-hour.C:
			return false, true
		case <-look.C:
			if p.clockWasSet() {
				return false, true
			}
			now := panelAddrsNow()
			if now != at && now == last {
				return false, true
			}
			last = now
		}
	}
}

// panelAddrsNow is the LAN addresses the panel's names answer with, as text to compare.
func panelAddrsNow() string {
	ifaces := systemPanelIfaces()
	return fmt.Sprint(panelLANAddrs(ifaces), panelNDMHomeAddr(ifaces))
}

// panelTLSDir is where WayHop keeps the files of a certificate it obtains: beside config.json.
func (s *Server) panelTLSDir() string {
	cfg := s.config()
	if cfg.Path() == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(cfg.Path()), "tls")
}

// panelACMETick does one round: DNS record, certificate in service, renewal when due.
func (s *Server) panelACMETick(ctx context.Context, force bool) {
	defer s.keepPanelPair()
	p := s.panelACMEState()
	cfg := s.config()
	var a *config.PanelACME
	if cfg.PanelTLS != nil && cfg.PanelTLS.ACME != nil {
		cp := *cfg.PanelTLS.ACME
		a = &cp
	}
	s.clearPanelAddresses(ctx)
	onKeenetic := p.keenetic != nil && p.keenetic()
	if a == nil {
		unread := s.loadPanelFiles() != nil // the reason is in the log since the start, and in Settings
		// A certificate of the operator's (added in Settings or named in config.json) that carries
		// wayhop.lan: the router's DNS answers that name, as it does for one WayHop obtains.
		var lan []net.IP
		var home net.IP
		names := s.panelOwnLocalNames(&cfg)
		if unread {
			// What the certificate carries is not known now. The name stays, over plain HTTP: it may be the
			// only address of the panel its owner knows. NDM's saved lines are left as they are (below).
			names = []string{panelLocalName}
		}
		if names != nil {
			ifaces := systemPanelIfaces()
			lan, home = panelLANAddrs(ifaces), panelNDMHomeAddr(ifaces)
		}
		if _, err := p.hosts.sync(names, lan); err != nil {
			log.Printf("panel HTTPS: %v", err)
		}
		if onKeenetic && !unread && (names != nil || !p.ndm.idle()) { // no address now: sync leaves the lines
			if _, err := p.ndm.sync(ctx, names, home); err != nil {
				log.Printf("panel HTTPS: %v", err)
			}
		}
		return
	}
	ifaces := systemPanelIfaces()
	lan := panelLANAddrs(ifaces)
	if _, err := p.hosts.syncEntries(panelHostEntries(*a, lan)); err != nil {
		log.Printf("panel HTTPS: %v", err)
	}
	// Without an address of the home segment the lines stay as they are, as in sync.
	if home := panelNDMHomeAddr(ifaces); onKeenetic && home != nil {
		if _, err := p.ndm.sync(ctx, panelNamesAt(*a, home), home); err != nil {
			log.Printf("panel HTTPS: %v", err)
		}
	}
	s.publishPanelAddressIfChanged(ctx, *a, lan)
	dir := s.panelTLSDir()
	if dir == "" {
		return
	}
	certPath, keyPath := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "key.pem")
	// The files from an earlier run, put in service at start.
	if s.currentPanelCert() == nil {
		if pc, err := LoadPanelCert(certPath, keyPath); err == nil && pc.Leaf() != nil && slices.Contains(pc.Leaf().DNSNames, panelCertName(*a)) {
			s.servePanelCertFor(pc, samePanelName(*a))
		}
	}
	now := p.clock()
	s.panelCTCheck(ctx, *a, dir, now)
	// Asked for again before the certificate it asked for came: this one is the answer.
	force = force && !panelTooNewToRenew(s.currentPanelCert().Leaf(), panelCertName(*a), now)
	if !force && !s.panelRenewalNow(ctx, s.currentPanelCert().Leaf(), panelCertName(*a), now) {
		return
	}
	p.mu.Lock()
	wait := !force && now.Before(p.nextAttempt)
	p.mu.Unlock()
	if wait {
		return
	}
	if a.Token == config.RedactedMark || a.Token == "" {
		s.panelACMEFailed(errors.New("the DNS provider token is not stored here (a backup restored without secrets): enter it in Settings"), force)
		return
	}
	early := !force && !panelRenewalDue(s.currentPanelCert().Leaf(), panelCertName(*a), now)
	attempt, stop := context.WithCancel(ctx)
	p.setWorking(true, stop)
	err := s.renewPanelCert(attempt, *a, dir, certPath, keyPath)
	p.setWorking(false, nil)
	stopped := attempt.Err() != nil
	stop()
	if err != nil {
		if cur := s.config().PanelTLS; stopped || cur == nil || cur.ACME == nil || !samePanelACME(*cur.ACME, *a) {
			// The setting changed meanwhile (or was switched off and on), and the change woke the loop: the
			// new one is tried in the next round, at once. Counted as a failure, the old one held a corrected
			// token back for an hour. Or WayHop is stopping.
			return
		}
		s.panelACMEFailed(err, force)
		return
	}
	// A certificate minutes old that is due again means this router's clock runs far ahead. Ordering at
	// every round would spend Let's Encrypt's five a week in an evening, so the next one waits a day.
	var next time.Time
	said := ""
	if panelRenewalDue(s.currentPanelCert().Leaf(), panelCertName(*a), now) {
		next, said = now.Add(panelACMEMaxWait), panelClockAhead
		log.Printf("panel HTTPS: %s", said)
	}
	p.mu.Lock()
	p.lastAttempt, p.lastError, p.failures, p.nextAttempt = now, said, 0, next
	if early {
		p.early = now
	}
	p.mu.Unlock()
}

// samePanelName reports a setting that still asks for a's name.
func samePanelName(a config.PanelACME) func(*config.PanelTLS) bool {
	return func(cur *config.PanelTLS) bool {
		return cur.ACME != nil && cur.ACME.Domain == a.Domain && cur.ACME.Provider == a.Provider
	}
}

// samePanelACME reports whether two settings order the same certificate the same way (PublishLAN is about
// an address record only).
func samePanelACME(a, b config.PanelACME) bool {
	a.PublishLAN, b.PublishLAN = false, false
	return a == b
}

func (p *panelACME) setWorking(on bool, stop context.CancelFunc) {
	p.mu.Lock()
	p.working, p.stop = on, stop
	p.mu.Unlock()
}

// panelClockAhead is said when a new certificate already looks due for renewal.
const panelClockAhead = "the certificate is new but already looks due for renewal: this router's clock is probably ahead, check its date"

// panelACMEFailed plans the next try after err. A try asked for by hand takes the place of the last one: it
// does not make the pause longer, or five clicks during an outage put WayHop's own next try a day off.
func (s *Server) panelACMEFailed(err error, byHand bool) {
	p := s.panelACMEState()
	now := p.clock()
	p.mu.Lock()
	if byHand && p.failures > 0 {
		p.failures--
	}
	wait := panelACMEFirstTry << min(p.failures, 5)
	if wait > panelACMEMaxWait {
		wait = panelACMEMaxWait
	}
	p.failures++
	p.lastAttempt, p.lastError, p.nextAttempt = now, err.Error(), now.Add(wait)
	p.mu.Unlock()
	log.Printf("panel HTTPS: the certificate was not obtained, next try in %s: %v", wait, err)
}

// panelRenewalDue reports whether leaf (nil: none) needs replacing for domain at now.
func panelRenewalDue(leaf *x509.Certificate, domain string, now time.Time) bool {
	if leaf == nil || !slices.Contains(leaf.DNSNames, domain) {
		return true
	}
	return now.After(panelFixedRenewal(leaf))
}

// panelTooNewToRenew reports whether leaf serves domain, is not due and is only days old: Let's Encrypt
// issues five a week for one set of names, and a click must not spend them.
func panelTooNewToRenew(leaf *x509.Certificate, domain string, now time.Time) bool {
	return leaf != nil && !panelRenewalDue(leaf, domain, now) && now.Sub(leaf.NotBefore) < panelManualRenewMinAge
}

// panelFixedRenewal is when a third of leaf's lifetime is left.
func panelFixedRenewal(leaf *x509.Certificate) time.Time {
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	return leaf.NotAfter.Add(-life / 3)
}

// panelRenewalNow is panelRenewalDue brought forward by the authority's renewal window, when it has
// one for leaf.
func (s *Server) panelRenewalNow(ctx context.Context, leaf *x509.Certificate, domain string, now time.Time) bool {
	if panelRenewalDue(leaf, domain, now) {
		return true
	}
	at := s.panelARIRenewAt(ctx, leaf, now)
	if at.IsZero() || now.Before(at) {
		return false
	}
	// Once a day on the window's word alone: a window in the past for each new certificate too (the
	// authority's mistake, or this router's clock) would order one every round, and Let's Encrypt gives
	// five a week.
	p := s.panelACMEState()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.early.IsZero() || now.Sub(p.early) >= panelACMEMaxWait
}

// panelARIRenewAt is the moment picked in the authority's window for leaf (zero: none known), asking
// again when the last answer's Retry-After has passed. A failure keeps what was known.
func (s *Server) panelARIRenewAt(ctx context.Context, leaf *x509.Certificate, now time.Time) time.Time {
	p := s.panelACMEState()
	if p.renewalInfo == nil || leaf == nil || leaf.SerialNumber == nil {
		return time.Time{}
	}
	serial := leaf.SerialNumber.String()
	p.mu.Lock()
	known := p.ari
	p.mu.Unlock()
	if known.serial == serial && now.Before(known.next) {
		return known.at
	}
	w, err := p.renewalInfo(ctx, leaf)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ari.serial != serial {
		p.ari = panelARI{serial: serial}
	}
	if err != nil {
		wait := ariRetryOnError
		if errors.Is(err, panelacme.ErrNoARI) {
			wait = panelARINoInfo
		}
		p.ari.next = now.Add(wait)
		if msg := err.Error(); msg != p.ari.err {
			p.ari.err = msg
			log.Printf("panel HTTPS: renewal information not read (the fixed schedule holds): %v", err)
		}
		return p.ari.at
	}
	p.ari.err = ""
	if !w.Start.Equal(p.ari.start) || !w.End.Equal(p.ari.end) {
		p.ari.start, p.ari.end = w.Start, w.End
		p.ari.at = w.Start
		if span := w.End.Sub(w.Start); span > 0 {
			p.ari.at = w.Start.Add(time.Duration(mrand.Int64N(int64(span))))
		}
		if p.ari.at.Before(panelFixedRenewal(leaf)) {
			log.Printf("panel HTTPS: the certificate authority asks for renewal from %s", p.ari.at.UTC().Format(time.RFC3339))
		}
	}
	p.ari.next = now.Add(w.RetryAfter)
	return p.ari.at
}

// ariRetryOnError is how long a failed ARI request is left before asking again.
const ariRetryOnError = 6 * time.Hour

// renewPanelCert obtains a certificate for a and puts it in service.
func (s *Server) renewPanelCert(ctx context.Context, a config.PanelACME, dir, certPath, keyPath string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("certificate directory: %w", err)
	}
	// Asked before the order: a certificate that cannot be kept is one of the week's five all the same.
	if n, ok := panelFreeBytes(dir); ok && n < panelRoom {
		return fmt.Errorf("not enough free space for a certificate in %s: %d KiB left", dir, n>>10)
	}
	accountKey, err := loadOrMakeKey(filepath.Join(dir, "account.key"))
	if err != nil {
		return fmt.Errorf("ACME account key: %w", err)
	}
	certKey, err := panelacme.NewKey()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	chain, err := s.panelACMEState().obtain(ctx, a, accountKey, certKey, []string{panelCertName(a)})
	if err != nil {
		return err
	}
	if !pemIsCertificate(chain) {
		return errors.New("the certificate authority answered without a certificate")
	}
	keyPEM, err := panelacme.MarshalKey(certKey)
	if err != nil {
		return err
	}
	if err := replacePanelPair(certPath, chain, 0o644, keyPath, keyPEM); err != nil {
		return err
	}
	pc, err := LoadPanelCert(certPath, keyPath)
	if err != nil {
		return err
	}
	if err := recordIssued(dir, pc.Leaf()); err != nil {
		log.Printf("panel HTTPS: the certificate was not recorded as WayHop's (the CT check may report it): %v", err)
	}
	// The operator may have switched HTTPS off, or to another name, while this one was being
	// obtained (minutes): then it is not put in service (the files stay for a later switch back).
	if !s.servePanelCertFor(pc, samePanelName(a)) {
		return nil
	}
	log.Printf("panel HTTPS: certificate for %s in service until %s", a.Domain, pc.Leaf().NotAfter.UTC().Format("2006-01-02"))
	return nil
}

// panelPropagation is the pause between setting the DNS record and asking the authority to read it; 0:
// the issuer's own. A variable for tests.
var panelPropagation time.Duration

// obtainPanelCert is the real obtain: Let's Encrypt through the configured DNS provider.
func obtainPanelCert(ctx context.Context, a config.PanelACME, accountKey, certKey crypto.Signer, names []string) ([]byte, error) {
	client := &http.Client{Timeout: time.Minute}
	var prov panelacme.Provider
	if a.Provider == config.PanelACMEService {
		ns, err := panelNameService(a, client)
		if err != nil {
			return nil, err
		}
		prov = ns
	} else {
		duck, err := panelacme.NewDuckDNS(a.Domain, a.Token, client, "")
		if err != nil {
			return nil, err
		}
		prov = duck
	}
	iss := &panelacme.Issuer{AccountKey: accountKey, Provider: prov, HTTPClient: client, Propagation: panelPropagation}
	return iss.Obtain(ctx, names, certKey)
}

// panelNameService is the name service client of a.
func panelNameService(a config.PanelACME, client *http.Client) (*panelacme.NameService, error) {
	key, err := panelacme.ServiceKey(a.Token)
	if err != nil {
		return nil, err
	}
	return &panelacme.NameService{URL: a.Service, Domain: a.Domain, Key: key, Client: client}, nil
}

// publishPanelAddress is the real publish: the public address records set to ips, or cleared (none).
// DuckDNS holds one address, the first; the name service one name per address.
func publishPanelAddress(ctx context.Context, a config.PanelACME, ips []net.IP) error {
	client := &http.Client{Timeout: time.Minute}
	if a.Provider == config.PanelACMEService {
		ns, err := panelNameService(a, client)
		if err != nil {
			return err
		}
		_, err = ns.SetAddresses(ctx, ips)
		return err
	}
	duck, err := panelacme.NewDuckDNS(a.Domain, a.Token, client, "")
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		return duck.ClearAddress(ctx, a.Domain)
	}
	return duck.SetAddress(ctx, a.Domain, ips[0])
}

// panelServiceMaxAddrs is how many address names the name service keeps for one router.
const panelServiceMaxAddrs = 4

// panelPublished is the addresses a's public records should hold: the first LAN address while
// PublishLAN is on (DuckDNS), every LAN address up to the service's limit (the name service, whose
// names exist for that). None: nothing is published.
func panelPublished(a config.PanelACME, lan []net.IP) []net.IP {
	switch {
	case a.Provider == config.PanelACMEService:
		return lan[:min(len(lan), panelServiceMaxAddrs)]
	case a.PublishLAN && len(lan) > 0:
		return lan[:1]
	}
	return nil
}

// panelPublishes reports whether a publishes addresses at all.
func panelPublishes(a config.PanelACME) bool {
	return a.Provider == config.PanelACMEService || a.PublishLAN
}

// panelCertName is the name a's certificate carries: the DuckDNS name, or the wildcard under the
// name service's label.
func panelCertName(a config.PanelACME) string {
	if a.Provider == config.PanelACMEService {
		return "*." + a.Domain
	}
	return a.Domain
}

// panelNamesAt is the router-local names that answer with ip: the DuckDNS name or the address's own
// name under the label, and wayhop.lan.
func panelNamesAt(a config.PanelACME, ip net.IP) []string {
	if ip == nil {
		return nil
	}
	if a.Provider == config.PanelACMEService {
		return []string{panelacme.DashedName(ip, a.Domain), panelLocalName}
	}
	return []string{a.Domain, panelLocalName}
}

// panelHostEntries is the hosts file for a at the LAN addresses lan.
func panelHostEntries(a config.PanelACME, lan []net.IP) []panelHostEntry {
	var out []panelHostEntry
	for _, ip := range lan {
		out = append(out, panelHostEntry{ip: ip, names: panelNamesAt(a, ip)})
	}
	return out
}

// publishPanelAddressIfChanged keeps the public address records (panelPublished) current: at start,
// when switched on, and when the LAN addresses change.
func (s *Server) publishPanelAddressIfChanged(ctx context.Context, a config.PanelACME, lan []net.IP) {
	p := s.panelACMEState()
	ips := panelPublished(a, lan)
	if len(ips) == 0 || a.Token == config.RedactedMark || a.Token == "" {
		return
	}
	parts := make([]string, len(ips))
	for i, ip := range ips {
		parts[i] = ip.String()
	}
	key := a.Domain + "=" + strings.Join(parts, ",")
	p.mu.Lock()
	same := p.published == key
	p.mu.Unlock()
	if same {
		return
	}
	if err := p.publish(ctx, a, ips); err != nil {
		log.Printf("panel HTTPS: the public address record was not set: %v", err)
		return
	}
	p.mu.Lock()
	p.published = key
	p.mu.Unlock()
}

// loadOrMakeKey reads an ECDSA key, or makes and stores one. The ACME account key is kept across
// renewals and reinstalls: Let's Encrypt limits how many accounts one address may create. A damaged
// one (empty after a power cut) is replaced: the account holds nothing, and without a key renewal ends.
func loadOrMakeKey(path string) (*ecdsa.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		k, err := panelacme.ParseKey(b)
		if err == nil {
			return k, nil
		}
		log.Printf("panel HTTPS: the ACME account key is damaged, a new account is made: %v", err)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := panelacme.NewKey()
	if err != nil {
		return nil, err
	}
	b, err := panelacme.MarshalKey(k)
	if err != nil {
		return nil, err
	}
	return k, writeFileAtomic(path, b, 0o600)
}

// writeFileAtomic writes through a temporary file and a rename, so a reader sees the old file or the
// new one, never half of one; synced, or a power cut soon after leaves the new name on an empty file.
func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	return atomicfile.Write(path, b, mode)
}

// panelRoom is the free space an order needs: the chain, its key, the record of it, and a margin.
const panelRoom = 64 << 10

// panelFreeBytes is the free space where dir is; a variable for tests.
var panelFreeBytes = updater.AvailBytes

// replacePanelPair replaces a certificate and its key together: both are written and synced before either
// takes its name, so a full flash or a power cut leaves the old pair, not a new key beside the old
// certificate, which would serve nothing from the next start on.
func replacePanelPair(certPath string, certPEM []byte, certMode os.FileMode, keyPath string, keyPEM []byte) error {
	newCert, newKey := certPath+panelStaged, keyPath+panelStaged
	err := atomicfile.WriteSynced(newKey, keyPEM, 0o600)
	if err == nil {
		err = atomicfile.WriteSynced(newCert, certPEM, certMode)
	}
	if err == nil {
		err = os.Rename(newKey, keyPath)
	}
	if err == nil {
		err = os.Rename(newCert, certPath)
	}
	if err != nil {
		_, _ = os.Remove(newKey), os.Remove(newCert)
		return err
	}
	atomicfile.SyncDir(filepath.Dir(certPath))
	return nil
}

// panelStaged ends the name of a file replacePanelPair has not put in place yet.
const panelStaged = ".new"

// settlePanelFiles puts tls/ in order after a crash, at start, before anything reads or writes there. A
// replacement cut off between its two renames (the new key in place, its certificate still staged) is
// finished: that pair served nothing. Every other staged or temporary file goes: each is a private
// key, the ACME account or the DNS provider's token under a name nothing would look at again.
func (s *Server) settlePanelFiles() {
	dir := s.panelTLSDir()
	if dir == "" {
		return
	}
	for _, pair := range [][2]string{{panelACMECertFile, panelACMEKeyFile}, {panelOwnCertFile, panelOwnKeyFile}} {
		cert, key := filepath.Join(dir, pair[0]), filepath.Join(dir, pair[1])
		if _, _, err := loadPanelPair(cert, key); err != nil {
			if _, _, err := loadPanelPair(cert+panelStaged, key); err == nil && os.Rename(cert+panelStaged, cert) == nil {
				atomicfile.SyncDir(dir)
				log.Printf("panel HTTPS: finished a certificate replacement that was interrupted (%s)", pair[0])
			}
		}
		for _, p := range []string{key, cert, key + panelGood, cert + panelGood} {
			if err := os.Remove(p + panelStaged); err != nil && !errors.Is(err, os.ErrNotExist) {
				log.Printf("panel HTTPS: %v", err)
			}
		}
	}
	s.restorePanelPair()
	s.dropPanelLeftCopy()
	s.tightenPanelFiles(dir)
	atomicfile.RemoveStaleMatching(dir, "*.[0-9]*.tmp") // atomicfile's names only
}

// panelACMEStatus is what Settings shows of the loop.
type panelACMEStatus struct {
	// Working: an attempt is under way; LastError is about the one before it.
	Working     bool      `json:"working,omitempty"`
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	// NextAttempt is the try after a failure; absent when the certificate in service is not due by then
	// (a renewal by hand failed): the next one is RenewAfter's.
	NextAttempt time.Time `json:"next_attempt,omitzero"`
	// RenewAfter is when the certificate in service is renewed: a third of its life before expiry,
	// or the moment picked in the authority's window when that is earlier.
	RenewAfter time.Time `json:"renew_after,omitzero"`
}

func (s *Server) panelACMEStatus() panelACMEStatus {
	p := s.panelACMEState()
	leaf := s.currentPanelCert().Leaf()
	p.mu.Lock()
	defer p.mu.Unlock()
	st := panelACMEStatus{LastAttempt: p.lastAttempt, LastError: p.lastError, NextAttempt: p.nextAttempt, Working: p.working}
	if leaf != nil {
		st.RenewAfter = panelFixedRenewal(leaf)
		if leaf.SerialNumber != nil && p.ari.serial == leaf.SerialNumber.String() && !p.ari.at.IsZero() && p.ari.at.Before(st.RenewAfter) {
			st.RenewAfter = p.ari.at
		}
		if st.RenewAfter.After(st.NextAttempt) {
			st.NextAttempt = time.Time{}
		}
	}
	return st
}

// pemIsCertificate reports whether b starts with a PEM certificate (a guard on what obtain returned).
func pemIsCertificate(b []byte) bool {
	blk, _ := pem.Decode(b)
	return blk != nil && blk.Type == "CERTIFICATE"
}
