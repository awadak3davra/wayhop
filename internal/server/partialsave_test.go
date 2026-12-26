package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/config"
)

// A save that names one setting changes that one. A script that sent only what it knows got a 200, and
// everything it had not sent was gone.
func TestPartialSettingsSaveKeepsTheRest(t *testing.T) {
	s, _ := tgServerAt(t)
	no := false
	s.cfg.Gateway, s.cfg.FastDNSEnforce = true, &no
	s.cfg.FailSafe.Target, s.cfg.Watchdog.NotifyURL = "9.9.9.9", "https://hook.example/x"
	s.cfg.Updater.Mirrors = []string{"", "https://mirror.example/"}
	s.cfg.AllowedHosts = []string{"router.example", "panel.example"}
	s.cfg.Updater.Components = map[string]config.ComponentUpdate{"xray": {Auto: &no}}
	before := s.config()
	put := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handlePutConfig(w, httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(body)))
		return w
	}
	if w := put(`{"block_quic":true}`); w.Code != http.StatusOK {
		t.Fatalf("a save of one setting = %d %s", w.Code, w.Body)
	}
	want := before
	want.BlockQUIC = true
	if got := s.config(); !reflect.DeepEqual(got, want) {
		t.Fatalf("a save of one setting changed others:\n%+v\nwant\n%+v", got, want)
	}
	// Inside a block, too; a value sent empty is emptied, and the copy handed out earlier is untouched.
	if w := put(`{"failsafe":{"auto_reboot":true},"allowed_hosts":["other.example"],"watchdog":{"notify_url":""},"updater":{"components":{"xray":{"auto":true}}}}`); w.Code != http.StatusOK {
		t.Fatalf("a save inside a block = %d %s", w.Code, w.Body)
	}
	got := s.config()
	if got.FailSafe.Target != "9.9.9.9" || !got.FailSafe.AutoReboot || got.Watchdog.NotifyURL != "" ||
		!slices.Equal(got.AllowedHosts, []string{"other.example"}) || len(got.Updater.Mirrors) != 2 {
		t.Fatalf("after a save inside a block: %+v", got)
	}
	// The whole settings, read before (the revision says so): what was taken out of them is gone.
	if w := put(`{"rev":"x","listen":"` + got.Listen + `","ports":{"ui":8088,"clash":9090,"dns":5353,"mixed":7890},"failsafe":{"target":"9.9.9.9"}}`); w.Code != http.StatusOK || len(s.config().AllowedHosts) != 0 {
		t.Fatalf("whole settings without allowed_hosts = %d %s, stored %v", w.Code, w.Body, s.config().AllowedHosts)
	}
	if !slices.Equal(before.AllowedHosts, []string{"router.example", "panel.example"}) || *before.Updater.Components["xray"].Auto {
		t.Fatalf("the save wrote into a copy taken before it: %v", before.AllowedHosts)
	}
	if got.Telegram.Token != before.Telegram.Token || got.Auth.PasswordHash != before.Auth.PasswordHash {
		t.Fatal("the save touched the bot or the account")
	}
}

// A save without a revision does not put back what another one changed while it was being checked.
func TestPartialSettingsSaveDoesNotUndoAnotherOne(t *testing.T) {
	s, _ := tgServerAt(t)
	r := httptest.NewRequest(http.MethodPut, "/api/config", &betweenReads{Reader: strings.NewReader(`{"block_quic":true}`),
		then: func() {
			in := s.config()
			in.FailSafe.Target = "9.9.9.9"
			if err := s.persistConfig(&in); err != nil {
				t.Error(err)
			}
		}})
	w := httptest.NewRecorder()
	s.handlePutConfig(w, r)
	if got := s.config(); got.FailSafe.Target != "9.9.9.9" || got.BlockQUIC || w.Code == http.StatusOK {
		t.Fatalf("answer %d, fail-safe target %q, block_quic %v", w.Code, got.FailSafe.Target, got.BlockQUIC)
	}
}

// betweenReads runs then as the body is read: after the handler took its copy of the settings.
type betweenReads struct {
	io.Reader
	then func()
}

func (b *betweenReads) Read(p []byte) (int, error) {
	if b.then != nil {
		b.then()
		b.then = nil
	}
	return b.Reader.Read(p)
}

// Switching the bot off and on by API keeps its path, its server, its quiet hours and its alerts, and
// still sends the saved token to no other server.
func TestPartialTelegramSaveKeepsTheRest(t *testing.T) {
	s := tgServer(t)
	saved := config.Telegram{Enabled: true, Token: tgTestToken, APIBase: "http://127.0.0.1:9", Via: viaLocalProxy,
		AlertsOff: []string{"feeds"}, QuietFrom: "23:00", QuietTo: "07:00", Digest: "09:00"}
	if err := s.UpdateTelegram(func(tg *config.Telegram) error { *tg = saved; return nil }); err != nil {
		t.Fatal(err)
	}
	for _, on := range []string{"false", "true"} {
		if w := tgDo(t, s, http.MethodPut, "/api/telegram", `{"enabled":`+on+`}`); w.Code != http.StatusOK {
			t.Fatalf("enabled %s = %d %s", on, w.Code, w.Body)
		}
	}
	if got := s.Telegram(); !reflect.DeepEqual(got, saved) {
		t.Fatalf("the bot's settings after off and on:\n%+v\nwant\n%+v", got, saved)
	}
	if w := tgDo(t, s, http.MethodPut, "/api/telegram", `{"api_base":"http://127.0.0.1:8"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("the saved token may go to another server: %d", w.Code)
	}
	tgDo(t, s, http.MethodPut, "/api/telegram", `{"alerts_off":[],"digest":"","quiet_from":"","quiet_to":""}`)
	if got := s.Telegram(); len(got.AlertsOff) != 0 || got.Digest != "" || got.QuietFrom != "" || got.Via != viaLocalProxy {
		t.Fatalf("what was sent empty was not emptied: %+v", got)
	}

	if w := tgDo(t, s, http.MethodPut, "/api/telegram-bridge", `{"enabled":false,"port":1555,"cf_domain":"tg.example.com"}`); w.Code != http.StatusOK {
		t.Fatalf("bridge = %d %s", w.Code, w.Body)
	}
	if w := tgDo(t, s, http.MethodPut, "/api/telegram-bridge", `{"enabled":true}`); w.Code != http.StatusOK {
		t.Fatalf("bridge on = %d %s", w.Code, w.Body)
	}
	b := s.config().TelegramBridge
	if !b.Enabled || b.Port != 1555 || b.CFDomain != "tg.example.com" || b.Secret == "" {
		t.Fatalf("the bridge after switching it on: port %d, domain %q", b.Port, b.CFDomain)
	}
}

// One switch of a subscription's options leaves its filter alone.
func TestPartialSubscriptionOptionsKeepTheFilter(t *testing.T) {
	s, _ := subprune_setup(t, false)
	for _, body := range []string{`{"include":"de","exclude":"test","match_server":true}`, `{"prune":true}`} {
		w := httptest.NewRecorder()
		s.handleSubOptions(w, httptest.NewRequest(http.MethodPost, "/api/subscription/options", strings.NewReader(body)))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"include":"de"`) || !strings.Contains(w.Body.String(), `"match_server":true`) {
			t.Fatalf("%s = %d %s", body, w.Code, w.Body)
		}
	}
	if sub := s.config().Subscription; sub.Include != "de" || sub.Exclude != "test" || !sub.MatchServer || !sub.PruneOn() {
		t.Fatalf("stored %+v", sub)
	}
}

// A body with no provider in it changes the panel's HTTPS where there is one to change, and is refused
// where there is none. It used to switch HTTPS off and forget the name and the token.
func TestPartialPanelTLSSaveKeepsHTTPS(t *testing.T) {
	s, _ := acmeTestServer(t)
	put := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handlePutPanelTLS(w, httptest.NewRequest(http.MethodPut, "/api/panel/tls", strings.NewReader(body)))
		return w
	}
	want := *s.config().PanelTLS.ACME
	want.PublishLAN = true
	for _, body := range []string{`{"publish_lan":true}`, `{}`, `{"provider":"duckdns"}`, `{"domain":"myhome.duckdns.org"}`} {
		if w := put(body); w.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", body, w.Code, w.Body)
		}
		if got := s.config().PanelTLS; got == nil || got.ACME == nil || *got.ACME != want {
			t.Fatalf("after %s: %+v", body, got)
		}
	}
	if w := put(`{"publish_lan":false}`); w.Code != http.StatusOK || s.config().PanelTLS.ACME.PublishLAN {
		t.Fatalf("publish off = %d %s", w.Code, w.Body)
	}
	if w := put(`{"provider":""}`); w.Code != http.StatusOK || s.config().PanelTLS != nil {
		t.Fatalf("off = %d %s", w.Code, w.Body)
	}
	if w := put(`{"domain":"myhome.duckdns.org"}`); w.Code != http.StatusBadRequest || s.config().PanelTLS != nil {
		t.Fatalf("no provider while off = %d %s", w.Code, w.Body)
	}
}

// A switch whose field is missing or misspelled is refused: it read as "off".
func TestSwitchBodiesNeedTheirField(t *testing.T) {
	s, _ := subprune_setup(t, false)
	s.cfg.Updater.AutoUpdate = true
	s.cfg.Subscription.RefreshHours, s.cfg.Subscription.TargetGroup, s.cfg.Subscription.Name = 12, "g", "Home"
	for name, h := range map[string]http.HandlerFunc{"self auto": s.handleSelfAuto, "dns auto": s.handleDNSAutoSet, "refresh": s.handleSubAutoRefresh,
		"target": s.handleSubTarget, "name": s.handleSubRename} {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"enable":true,"hour":3}`)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d %s", name, w.Code, w.Body)
		}
	}
	c := s.config()
	if !c.Updater.AutoUpdate || c.Subscription.RefreshHours != 12 || c.Subscription.TargetGroup != "g" || c.Subscription.Name != "Home" {
		t.Fatalf("a refused body changed something: %+v %+v", c.Updater, c.Subscription)
	}
}

// Importing the stored link again without a User-Agent keeps the one it is fetched with; one sent empty
// clears it.
func TestReimportKeepsTheStoredUserAgent(t *testing.T) {
	s, _ := subprune_setup(t, false)
	asked := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.UserAgent()
		_, _ = io.WriteString(w, "trojan://x@203.0.113.1:443#A\n")
	}))
	defer srv.Close()
	s.cfg.Subscription = config.Subscription{URL: srv.URL + "/s", UserAgent: "Own/1.0"}
	for _, c := range []struct{ more, want string }{{"", "Own/1.0"}, {`,"user_agent":""`, ""}} {
		w := httptest.NewRecorder()
		s.handleSubscription(w, httptest.NewRequest(http.MethodPost, "/api/subscription", strings.NewReader(`{"url":"`+srv.URL+`/s"`+c.more+`}`)))
		if got := s.config().Subscription.UserAgent; w.Code != http.StatusOK || got != c.want || c.want != "" && asked != c.want {
			t.Fatalf("import with %q = %d, stored %q, asked as %q: %s", c.more, w.Code, got, asked, w.Body)
		}
	}
}
