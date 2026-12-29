package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestSubscriptionTitle_FromHeader exercises the full fetch path: a loopback
// httptest server returns a base64 "Profile-Title" header, and subscriptionTitle
// applied to the fetched response yields the decoded human name. allowInternalFetch
// relaxes the SSRF dial guard so the loopback httptest server is reachable.
//
// (The /api/subscription handler captures resp.Header and feeds it to
// subscriptionTitle; this test verifies the helper against a real fetched
// response so the wiring is proven end-to-end without depending on the handler's
// response shape.)
func TestSubscriptionTitle_FromHeader(t *testing.T) {
	s := servererrorpaths_server(t)
	s.allowInternalFetch = true // httptest binds loopback; relax the SSRF dial guard

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Profile-Title", "TWFpbiBTZXJ2ZXJz") // base64("Main Servers")
		_, _ = w.Write([]byte("vless://x@1.2.3.4:443#x"))
	}))
	defer upstream.Close()

	req, err := http.NewRequest(http.MethodGet, upstream.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := s.subscriptionFetchClient().Do(req)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	defer resp.Body.Close()

	if got := subscriptionTitle(resp.Header); got != "Main Servers" {
		t.Errorf("subscriptionTitle = %q, want %q", got, "Main Servers")
	}
}

// TestSubscriptionTitle_ContentDispositionFallback verifies the fallback: when no
// Profile-Title is present, a Content-Disposition filename becomes the name (with
// its extension dropped).
func TestSubscriptionTitle_ContentDispositionFallback(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Disposition", `attachment; filename="My VPN Provider.txt"`)
	if got := subscriptionTitle(h); got != "My VPN Provider" {
		t.Errorf("Content-Disposition fallback = %q, want %q", got, "My VPN Provider")
	}
}

// TestSubscriptionTitle_None returns "" when neither header carries a usable name,
// so the caller keeps its own default naming.
func TestSubscriptionTitle_None(t *testing.T) {
	if got := subscriptionTitle(http.Header{}); got != "" {
		t.Errorf("no headers = %q, want empty", got)
	}
	if got := subscriptionTitle(nil); got != "" {
		t.Errorf("nil header = %q, want empty", got)
	}
}

// TestSubscriptionTitle_RawHeader confirms a provider that sends the title verbatim
// (not base64) is honored. "Tokyo Edge" contains a space, so it is never valid
// base64 and passes through unchanged.
func TestSubscriptionTitle_RawHeader(t *testing.T) {
	h := http.Header{}
	h.Set("Profile-Title", "Tokyo Edge")
	if got := subscriptionTitle(h); got != "Tokyo Edge" {
		t.Errorf("raw Profile-Title = %q, want %q", got, "Tokyo Edge")
	}
}

// The subscription is stored by the address inside an app's link, so the refresh and a later import of
// the plain address both find it.
func TestSubscriptionFromAnAppLink(t *testing.T) {
	far := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/s" && r.URL.Query().Get("token") == "1" {
			_, _ = w.Write([]byte("trojan://pw@h.example:443#Berlin\n"))
		}
	}))
	defer far.Close()
	s := cfgFileServer(t)
	s.allowInternalFetch = true
	addr := far.URL + "/s?token=1"
	for _, link := range []string{"happ://add/" + addr + "#x", "sing-box://import-remote-profile?url=" + url.QueryEscape(addr), " " + addr + " "} {
		b, _ := json.Marshal(map[string]any{"url": link, "sub": "new"})
		w := opshandlers_post(s.handleSubscription, "/api/subscription", string(b))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Berlin") {
			t.Fatalf("%q: %d %s", link, w.Code, w.Body)
		}
		if c := s.config(); c.Subscription.URL != addr || len(c.MoreSubscriptions) != 0 {
			t.Errorf("%q: stored %q and %d more", link, c.Subscription.URL, len(c.MoreSubscriptions))
		}
	}
	w := opshandlers_post(s.handleSubscription, "/api/subscription", `{"url":"happ://crypt4/AAAA","sub":"new"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "encrypted for one app") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
