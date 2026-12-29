package server

import (
	"context"
	"crypto"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wayhop/internal/config"
)

// busyACME is a server whose certificate order waits until the test lets it go, or until the loop
// stops it: what an operator does in Settings meanwhile is what these tests are about.
type busyACME struct {
	t       *testing.T
	s       *Server
	orders  atomic.Int32
	stopped atomic.Int32
	started chan struct{}
	release chan error // nil: the certificate is issued
	done    chan struct{}
}

func newBusyACME(t *testing.T) *busyACME {
	t.Helper()
	b := &busyACME{t: t, started: make(chan struct{}, 8), release: make(chan error, 8)}
	b.s, _ = acmeTestServer(t)
	calls := 0
	real := fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
	b.s.panelACMEState().obtain = func(ctx context.Context, a config.PanelACME, ak, ck crypto.Signer, names []string) ([]byte, error) {
		b.orders.Add(1)
		b.started <- struct{}{}
		select {
		case <-ctx.Done():
			b.stopped.Add(1)
			return nil, ctx.Err()
		case err := <-b.release:
			if err != nil {
				return nil, err
			}
			return real(ctx, a, ak, ck, names)
		}
	}
	return b
}

// order starts a round and returns once its order is under way.
func (b *busyACME) order(force bool) {
	b.t.Helper()
	b.done = make(chan struct{})
	go func() { defer close(b.done); b.s.panelACMETick(context.Background(), force) }()
	b.wait(b.started, "the order did not start")
}

func (b *busyACME) wait(c <-chan struct{}, why string) {
	b.t.Helper()
	select {
	case <-c:
	case <-time.After(10 * time.Second):
		b.t.Fatal(why)
	}
}

// next is the round the loop would start now, if any: at once, not after an hour.
func (b *busyACME) next() bool {
	b.t.Helper()
	select {
	case force := <-b.s.panelACMEState().kick:
		b.done = make(chan struct{})
		go func() { defer close(b.done); b.s.panelACMETick(context.Background(), force) }()
		return true
	default:
		return false
	}
}

func (b *busyACME) send(method, path, body string) *httptest.ResponseRecorder {
	b.t.Helper()
	w, r := httptest.NewRecorder(), httptest.NewRequest(method, path, strings.NewReader(body))
	if method == http.MethodPost {
		b.s.handleRenewPanelTLS(w, r)
	} else {
		b.s.handlePutPanelTLS(w, r)
	}
	if w.Code >= 300 {
		b.t.Fatalf("%s %s: %d %s", method, body, w.Code, w.Body.String())
	}
	return w
}

const (
	busySame  = `{"provider":"duckdns","domain":"myhome.duckdns.org","token":"","publish_lan":false}`
	busyLAN   = `{"provider":"duckdns","domain":"myhome.duckdns.org","token":"","publish_lan":true}`
	busyToken = `{"provider":"duckdns","domain":"myhome.duckdns.org","token":"11111111-1111-4111-8111-111111111111","publish_lan":false}`
)

// "Renew now" pressed while a certificate is being obtained: the click waited in the queue and ordered a
// second certificate the moment the first one came, out of the five a week Let's Encrypt gives.
func TestRenewDuringAnOrderDoesNotOrderTwice(t *testing.T) {
	b := newBusyACME(t)
	b.order(false)
	b.send(http.MethodPost, "/api/panel/tls/renew", `{}`)
	b.release <- nil
	b.wait(b.done, "the round did not end")
	if b.next() {
		b.release <- nil
		b.wait(b.done, "the second round did not end")
	}
	if n := b.orders.Load(); n != 1 || b.s.currentPanelCert() == nil {
		t.Fatalf("%d orders, in service: %v", n, b.s.currentPanelCert() != nil)
	}
	// The same when the click got into the queue a moment before the order began.
	b.release <- nil
	b.s.panelACMETick(context.Background(), true)
	if n := b.orders.Load(); n != 1 {
		t.Fatalf("a certificate minutes old was ordered again (%d orders)", n)
	}
}

// The same click while the order fails: no second try the moment the first one ends. Let's Encrypt allows
// five failed checks an hour, and the pause is there for that.
func TestRenewDuringAnOrderThatFailsKeepsThePause(t *testing.T) {
	b := newBusyACME(t)
	b.order(false)
	b.send(http.MethodPost, "/api/panel/tls/renew", `{}`)
	b.release <- errors.New("panelacme: authorization for myhome.duckdns.org: invalid")
	b.wait(b.done, "the round did not end")
	if b.next() {
		t.Fatal("tried again at once")
	}
	if st := b.s.panelACMEStatus(); st.LastError == "" || st.NextAttempt.IsZero() {
		t.Fatalf("last error %q, next attempt %v", st.LastError, st.NextAttempt)
	}
	b.send(http.MethodPost, "/api/panel/tls/renew", `{}`) // and one after it is a try at once
	b.release <- nil
	if !b.next() {
		t.Fatal("a click after the failure did nothing")
	}
	b.wait(b.done, "the round did not end")
	if b.s.currentPanelCert() == nil {
		t.Fatal("no certificate")
	}
}

// Save pressed again, or the LAN address box ticked, while a certificate is being obtained: the same order
// was stopped, counted as a failure ("context canceled") and tried again an hour later.
func TestSavingTheSameSettingKeepsTheOrder(t *testing.T) {
	old := systemPanelIfaces
	systemPanelIfaces = func() []panelIface {
		return []panelIface{{name: "br-lan", up: true, addrs: []net.IP{net.ParseIP("10.77.0.1")}}}
	}
	t.Cleanup(func() { systemPanelIfaces = old })
	for name, body := range map[string]string{"the same": busySame, "the LAN address too": busyLAN} {
		t.Run(name, func(t *testing.T) {
			b := newBusyACME(t)
			published := 0
			b.s.panelACMEState().publish = func(context.Context, config.PanelACME, []net.IP) error { published++; return nil }
			b.order(false)
			b.send(http.MethodPut, "/api/panel/tls", body)
			b.release <- nil
			b.wait(b.done, "the round did not end")
			if st := b.s.panelACMEStatus(); st.LastError != "" || !st.NextAttempt.IsZero() || b.s.currentPanelCert() == nil {
				t.Fatalf("last error %q, next attempt %v, in service: %v", st.LastError, st.NextAttempt, b.s.currentPanelCert() != nil)
			}
			if !b.next() {
				t.Fatal("the change did not wake the loop")
			}
			b.wait(b.done, "the second round did not end")
			if want := strings.Count(body, "true"); b.orders.Load() != 1 || b.stopped.Load() != 0 || published != want {
				t.Fatalf("%d orders, %d stopped, %d published (want %d)", b.orders.Load(), b.stopped.Load(), published, want)
			}
		})
	}
}

// Another token, or off and on again: the order under way is stopped, is no failure, and the new one starts
// at once.
func TestAChangedSettingOrdersAtOnce(t *testing.T) {
	for name, bodies := range map[string][]string{
		"another token":    {busyToken},
		"off and on again": {`{"provider":""}`, strings.Replace(busySame, `"token":""`, `"token":"`+testPanelToken+`"`, 1)},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBusyACME(t)
			b.order(false)
			for _, body := range bodies {
				b.send(http.MethodPut, "/api/panel/tls", body)
			}
			b.wait(b.done, "the old order was not stopped")
			if st := b.s.panelACMEStatus(); st.LastError != "" || !st.NextAttempt.IsZero() {
				t.Fatalf("a stopped order counted as a failure: %q, next attempt %v", st.LastError, st.NextAttempt)
			}
			b.release <- nil
			if !b.next() {
				t.Fatal("the change did not wake the loop")
			}
			b.wait(b.done, "the new round did not end")
			if b.orders.Load() != 2 || b.stopped.Load() != 1 || b.s.currentPanelCert() == nil {
				t.Fatalf("%d orders, %d stopped, in service: %v", b.orders.Load(), b.stopped.Load(), b.s.currentPanelCert() != nil)
			}
		})
	}
}

// A click is one try more, not a longer pause: five of them during an outage put WayHop's own next try a
// day off.
func TestRenewClicksDoNotStretchTheBackoff(t *testing.T) {
	b := newBusyACME(t)
	p := b.s.panelACMEState()
	now := time.Now()
	p.now = func() time.Time { return now }
	fail := func(force bool) time.Duration {
		b.release <- errors.New("no such host")
		b.s.panelACMETick(context.Background(), force)
		return b.s.panelACMEStatus().NextAttempt.Sub(now)
	}
	if d := fail(false); d != time.Hour {
		t.Fatalf("first failure: next try in %v", d)
	}
	for range 5 {
		if d := fail(true); d != time.Hour {
			t.Fatalf("after a click: next try in %v", d)
		}
	}
	now = now.Add(time.Hour + time.Second)
	if d := fail(false); d != 2*time.Hour {
		t.Fatalf("WayHop's own second failure: next try in %v", d)
	}
}

// A renewal by hand that failed while the certificate is good for weeks: no next try is planned, and
// Settings named a moment that passed without one.
func TestNoNextTryWhileTheCertificateIsGood(t *testing.T) {
	b := newBusyACME(t)
	p := b.s.panelACMEState()
	b.release <- nil
	b.s.panelACMETick(context.Background(), false)
	at := time.Now().Add(panelManualRenewMinAge + time.Hour)
	p.now = func() time.Time { return at }
	b.release <- errors.New("no such host")
	b.s.panelACMETick(context.Background(), true)
	st := b.s.panelACMEStatus()
	if st.LastError == "" || !st.NextAttempt.IsZero() || !st.RenewAfter.After(at) {
		t.Fatalf("last error %q, next attempt %v, renewal %v", st.LastError, st.NextAttempt, st.RenewAfter)
	}
}

// A renewal asked for while a plain wake-up waits in the queue is not lost behind it.
func TestARenewalIsNotLostBehindAWakeUp(t *testing.T) {
	b := newBusyACME(t)
	b.s.KickPanelACME(false)
	b.s.KickPanelACME(true)
	b.s.KickPanelACME(false)
	if force, ok := b.s.panelACMEState().waitRound(context.Background(), panelAddrsNow(), time.Hour); !force || !ok {
		t.Fatalf("force=%v ok=%v", force, ok)
	}
}
