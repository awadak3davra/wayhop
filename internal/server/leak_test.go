package server

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// lockedLog collects what log.Printf writes while a test runs.
type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func captureLog(t *testing.T) *lockedLog {
	t.Helper()
	l := &lockedLog{}
	log.SetOutput(l)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return l
}

// The core guard's refusal named a remote list by its whole address, and a list address may carry the
// account's token in its path or query. The refusal stands in GET /api/state (a read-only API token
// reads it), in the log and in the alert that goes to the webhook and to Telegram.
func TestCoreGuardRefusalHidesTheListAddress(t *testing.T) {
	const token = "ListToken-SeCrEt0043"
	list := model.RoutingList{ID: "names", Name: "Names", Enabled: true, Outbound: "ks",
		Source: "https://lists.example.net/" + token + "/names.srs?token=" + token}
	src := model.Profile{Groups: []model.Group{{ID: "ks", Name: "safe", Type: "selector", Members: []string{"v1"}, KillSwitch: true}},
		RoutingLists: []model.RoutingList{list}}
	list.Outbound = model.OutboundBlock
	form := model.Profile{Groups: src.Groups, RoutingLists: []model.RoutingList{list}}
	_, err := coreFreeRefusals(src, form, nil)
	if err == nil {
		t.Fatal("a kill-switched remote list without its content must be refused")
	}
	if !strings.Contains(err.Error(), "https://lists.example.net/") {
		t.Errorf("the refusal must still say whose list it is: %v", err)
	}

	logged := captureLog(t)
	s, h, _ := authTestServer(t)
	cookie, csrf := setupAuth(t, h, false, nil)
	read := makeToken(t, h, cookie, csrf, "monitor", apiScopeRead)
	s.coreGuardFailed(fmt.Errorf("the configuration cannot be moved off sing-box: %w", err))
	w := tokenRequest(t, h, http.MethodGet, "/api/state", "", read)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "core_guard") {
		t.Fatalf("/api/state = %d without the guard's error", w.Code)
	}
	if strings.Contains(w.Body.String(), token) {
		t.Error("/api/state shows the list's token to a read-only token")
	}
	if strings.Contains(logged.String(), token) {
		t.Error("the log shows the list's token")
	}
}

// An apostrophe is legal in an address and was read as its end: the token behind it stayed.
func TestRedactSubscriptionErrorReadsAnApostropheAsPartOfTheLink(t *testing.T) {
	for _, text := range []string{
		`Get "https://lists.example.net/bob's/a.txt?token=LinkToken-SeCrEt0049": EOF`,
		`Get "https://o'neil:LinkPass-SeCrEt0049@lists.example.net/a.txt": EOF`,
	} {
		if got := redactSubscriptionError(text); strings.Contains(got, "SeCrEt0049") || !strings.Contains(got, "https://lists.example.net/…\": EOF") {
			t.Errorf("redactSubscriptionError(%s) = %s", text, got)
		}
	}
}

// A subscription entry WayHop cannot read is named in the log and in the subscription's status by the
// reason, never by a piece of the entry: that piece is where the provider's password stands.
func TestSubscriptionRefreshReasonHoldsNoCredential(t *testing.T) {
	for name, body := range map[string]string{
		"clash pair without a space": "proxies:\n  - {name: a, type: trojan, server: 203.0.113.9, port: 443, password: okpassword1}\n" +
			"  - {name: b, type: trojan, server: 203.0.113.9, port: 443, password:SubPass-SeCrEt0044}\n",
		"unescaped slash in a password": "trojan://okpassword1@203.0.113.9:443?sni=example.com#a\n" +
			"hysteria2://user:SubPass-SeCrEt0044/x@203.0.113.9:8443?sni=example.com#b\n",
	} {
		t.Run(name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer up.Close()
			logged := captureLog(t)
			s, h, _ := authTestServer(t)
			cookie, _ := setupAuth(t, h, false, nil)
			s.allowInternalFetch = true
			s.cfgMu.Lock()
			s.cfg.Subscription = config.Subscription{URL: up.URL + "/sub", RefreshHours: 12}
			s.cfgMu.Unlock()
			if _, err := s.refreshSubscriptionOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			info := authRequest(t, h, http.MethodGet, "/api/subscription/info", "", cookie, "", false).Body.String()
			if !strings.Contains(info, "last_skipped_reason") || !strings.Contains(logged.String(), "first:") {
				t.Fatalf("the skipped entry was not reported: %s\n%s", info, logged.String())
			}
			for where, text := range map[string]string{"the subscription's status": info, "the log": logged.String()} {
				if strings.Contains(text, "SubPass-SeCrEt0044") {
					t.Errorf("%s holds the entry's password: %s", where, text)
				}
			}
		})
	}
}
