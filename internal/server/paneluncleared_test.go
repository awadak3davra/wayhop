package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
)

// An address whose record could not be cleared when HTTPS was switched off is cleared after a restart of
// WayHop too; it stayed in public DNS for good.
func TestAnUnclearedAddressIsClearedAfterARestart(t *testing.T) {
	s, dir := acmeTestServer(t)
	s.cfg.PanelTLS.ACME.PublishLAN = true
	down := true
	var cleared []string
	publish := func(_ context.Context, a config.PanelACME, ips []net.IP) error {
		if down {
			return errors.New("no internet")
		}
		if ips == nil {
			cleared = append(cleared, a.Domain+" "+a.Token)
		}
		return nil
	}
	calls := 0
	s.panelACMEState().obtain = fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
	s.panelACMEState().publish = publish
	put := func(body string) {
		t.Helper()
		w := httptest.NewRecorder()
		s.handlePutPanelTLS(w, httptest.NewRequest(http.MethodPut, "/api/panel/tls", strings.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		s.panelACMETick(context.Background(), false)
	}
	// Two names left one after the other, then off: each is still to be cleared.
	put(`{"provider":"duckdns","domain":"home.duckdns.org","publish_lan":true}`)
	put(`{"provider":""}`)
	path := filepath.Join(dir, "tls", panelUnclearedFile)
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v, want a file for the owner only", st, err)
	}

	again, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	hosts := s.panelACMEState().hosts
	s = &Server{cfg: again}
	p := s.panelACMEState()
	p.hosts, p.publish, p.keenetic = hosts, publish, func() bool { return false }
	s.panelACMETick(context.Background(), false)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a failed try forgot them: %v", err)
	}
	down = false
	s.panelACMETick(context.Background(), false)
	s.panelACMETick(context.Background(), false)
	if want := "myhome.duckdns.org " + testPanelToken + ", home.duckdns.org " + testPanelToken; strings.Join(cleared, ", ") != want {
		t.Errorf("cleared %q, want %q", cleared, want)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the token stays on the router: %v", err)
	}
}

// Switched on again under the same name: its record is wanted, and nothing clears it.
func TestAnAddressPublishedAgainIsNotCleared(t *testing.T) {
	s, dir := acmeTestServer(t)
	s.cfg.PanelTLS.ACME.PublishLAN = true
	on := s.cfg.PanelTLS
	p := s.panelACMEState()
	p.publish = func(_ context.Context, _ config.PanelACME, ips []net.IP) error {
		if ips == nil {
			t.Error("the record in use was cleared")
		}
		return nil
	}
	s.panelNameLeft(on, nil)
	s.clearPanelAddresses(context.Background())
	if _, err := os.Stat(filepath.Join(dir, "tls", panelUnclearedFile)); !os.IsNotExist(err) {
		t.Errorf("still kept: %v", err)
	}
}

// A name deleted at the provider is refused for ever: it is let go after a month, with its token.
func TestAnAddressThatCannotBeClearedIsLetGo(t *testing.T) {
	s, _ := acmeTestServer(t)
	s.cfg.PanelTLS.ACME.PublishLAN = true
	left := s.cfg.PanelTLS
	s.cfg.PanelTLS = nil
	p, now, tries := s.panelACMEState(), time.Now(), 0
	p.now = func() time.Time { return now }
	p.publish = func(context.Context, config.PanelACME, []net.IP) error { tries++; return errors.New("KO") }
	s.panelNameLeft(left, nil)
	for _, day := range []int{0, 29, 31, 32} {
		at := now
		now = now.Add(time.Duration(day) * 24 * time.Hour)
		s.clearPanelAddresses(context.Background())
		now = at
	}
	if tries != 3 || len(p.uncleared) != 0 {
		t.Errorf("%d tries, %d kept, want 3 and none", tries, len(p.uncleared))
	}
}
