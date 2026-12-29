package server

import (
	"context"
	"crypto"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"wayhop/internal/config"
)

// testClock is a router's clock that can be set, beside a steady one.
type testClock struct {
	mu     sync.Mutex
	wall   time.Time
	steady time.Duration
}

func (c *testClock) now() time.Time        { c.mu.Lock(); defer c.mu.Unlock(); return c.wall }
func (c *testClock) passed() time.Duration { c.mu.Lock(); defer c.mu.Unlock(); return c.steady }

func (c *testClock) in(p *panelACME) { p.now, p.steady = c.now, c.passed }

// pass lets d pass and sets the clock ahead by set besides.
func (c *testClock) pass(d, set time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall, c.steady = c.wall.Add(d+set), c.steady+d
}

const sinceEpoch = 57 * 365 * 24 * time.Hour

// The clock of a router without a battery is right a minute after the start: the certificate that failed
// by the old one is asked for again then, not an hour later.
func TestPanelACMETriesAgainOnceTheClockIsSet(t *testing.T) {
	s, _ := acmeTestServer(t)
	p, c := s.panelACMEState(), &testClock{wall: time.Unix(60, 0)}
	c.in(p)
	tried := make(chan bool, 4)
	calls := 0
	good := fakeObtain(t, p.clock, 90*24*time.Hour, &calls)
	p.obtain = func(ctx context.Context, a config.PanelACME, acc, key crypto.Signer, names []string) ([]byte, error) {
		ok := p.clock().Year() > 2020
		defer func() { tried <- ok }()
		if !ok {
			return nil, errors.New("x509: certificate has expired or is not yet valid")
		}
		return good(ctx, a, acc, key, names)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { s.PanelACMELoop(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	if <-tried {
		t.Fatal("the first try had the right clock")
	}
	c.pass(time.Minute, sinceEpoch)
	for failed := false; !failed; time.Sleep(time.Millisecond) {
		p.mu.Lock()
		if failed = p.failures > 0; failed {
			// time.Now's reading of the steady clock keeps the wait an hour long whatever the date says;
			// this clock has none, so the wait is put where that would.
			p.nextAttempt = c.wall.Add(59 * time.Minute)
		}
		p.mu.Unlock()
	}
	s.KickPanelACME(false) // the loop's own look comes once a minute (below)
	select {
	case ok := <-tried:
		if !ok {
			t.Error("tried by the old clock")
		}
	case <-time.After(5 * time.Second):
		t.Error("not tried again")
	}
}

func TestAClockThatWasSetStartsARound(t *testing.T) {
	c, p := &testClock{wall: time.Unix(60, 0)}, &panelACME{kick: make(chan bool, 1)}
	c.in(p)
	at := panelAddrsNow()
	round := func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		_, ok := p.waitRound(ctx, at, time.Millisecond)
		return ok
	}
	if round() {
		t.Error("a round before the clock was ever looked at")
	}
	p.markClock()
	c.pass(3*time.Hour, 2*time.Minute)
	if round() {
		t.Error("time that passed, or a small correction, started a round")
	}
	c.pass(time.Minute, sinceEpoch)
	if !round() {
		t.Error("the clock was set, and no round came")
	}

	// Its wait goes with it, once a day.
	failed := func() bool {
		p.nextAttempt, p.failures, p.lastError = p.clock().Add(time.Hour), 3, "x"
		p.markClock()
		return p.failures != 0 || p.lastError != "" || !p.nextAttempt.IsZero()
	}
	if failed() {
		t.Error("the old clock's failure still holds the next try back")
	}
	c.pass(time.Minute, -2*time.Hour)
	if !failed() {
		t.Error("a clock set twice within a day dropped the wait twice")
	}
	c.pass(25*time.Hour, 2*time.Hour)
	if failed() {
		t.Error("a day later the wait stays")
	}
	c.pass(time.Minute, 0)
	if !failed() {
		t.Error("the wait was dropped with the clock left alone")
	}
	if c.pass(time.Minute, -2*time.Hour); !round() {
		t.Error("a clock set back starts no round")
	}
}

// A name left while the clock was still at 1970 is not a month old once it is set.
func TestANameLeftByAnUnsetClockIsStillTried(t *testing.T) {
	s, _ := acmeTestServer(t)
	s.cfg.PanelTLS.ACME.PublishLAN = true
	left := s.cfg.PanelTLS
	s.cfg.PanelTLS = nil
	p, c := s.panelACMEState(), &testClock{wall: time.Unix(60, 0)}
	c.in(p)
	p.publish = func(context.Context, config.PanelACME, []net.IP) error { return errors.New("no internet") }
	s.panelNameLeft(left, nil)
	c.pass(time.Minute, sinceEpoch)
	for _, days := range []int{0, 29} {
		c.pass(time.Duration(days)*24*time.Hour, 0)
		s.clearPanelAddresses(context.Background())
		if len(p.uncleared) != 1 {
			t.Fatalf("given up %d days after the clock was set", days)
		}
	}
	c.pass(2*24*time.Hour, 0)
	s.clearPanelAddresses(context.Background())
	if len(p.uncleared) != 0 {
		t.Error("still tried after a month")
	}
}
