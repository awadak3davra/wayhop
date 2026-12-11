package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A timed refresh that imports something still says what it left out. The provider added a line
// this build refuses (an mKCP transport; XHTTP is kept now, disabled, see
// TestSubrefresh_XHTTPStoredDisabled) beside a good one: the refresh succeeds, the status
// counts the refused line and gives its reason, and the next clean refresh clears both.
func TestSubrefresh_RecordsWhatItLeftOut(t *testing.T) {
	kcp := "vless://11111111-2222-3333-4444-555555555555@198.51.100.8:443?type=kcp&security=tls&sni=example.com#new"
	body := subrefresh_sub(subrefresh_link2, kcp)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()
	s := subrefresh_server(t, ts.URL)

	added, err := s.refreshSubscriptionOnce(context.Background())
	if err != nil || added != 1 {
		t.Fatalf("refresh: added %d, error %v, want the one good line imported", added, err)
	}
	n, why := s.subStatus.skippedSnapshot()
	if n != 1 || !strings.Contains(why, "kcp") {
		t.Fatalf("left out: %d, %q, want 1 and a reason naming kcp", n, why)
	}
	if strings.Contains(why, "11111111-2222") {
		t.Errorf("the reason carries the link's secret: %q", why)
	}

	w := httptest.NewRecorder()
	s.handleSubInfo(w, httptest.NewRequest(http.MethodGet, "/api/subscription", nil))
	var info struct {
		LastError   string `json:"last_error"`
		LastSkipped int    `json:"last_skipped"`
		Reason      string `json:"last_skipped_reason"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if info.LastError != "" || info.LastSkipped != 1 || !strings.Contains(info.Reason, "kcp") {
		t.Errorf("status %+v, want no error, last_skipped 1 and the reason", info)
	}

	body = subrefresh_sub(subrefresh_link2)
	if _, err := s.refreshSubscriptionOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n, why := s.subStatus.skippedSnapshot(); n != 0 || why != "" {
		t.Errorf("after a clean refresh: %d, %q, want nothing left out", n, why)
	}
}

// The manual download refuses a body that broke off, as the timed refresh does: its last link cut
// short would otherwise be previewed as a connection.
func TestSubscriptionDownloadThatBreaksOffIsAnError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(subrefresh_link2))
	}))
	defer ts.Close()
	s := subrefresh_server(t, "")
	body, _ := json.Marshal(map[string]string{"url": ts.URL})
	w := servererrorpaths_post(s.handleSubscription, "/api/subscription", string(body))
	if w.Code != http.StatusBadGateway {
		t.Fatalf("truncated download: %d %s, want 502", w.Code, w.Body.String())
	}
	if msg := servererrorpaths_errMsg(t, w); !strings.Contains(msg, "broke off") {
		t.Errorf("error %q, want it to say the download broke off", msg)
	}
	if got := s.config().Subscription.URL; got != "" {
		t.Errorf("a failed download stored its URL for the timed refresh: %q", got)
	}
}
