package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The sign-in used to be asked for when the stream opened and never again: a browser signed out from
// another one, and a deleted API token, went on reading for as long as they kept the connection.
func TestTrafficStreamEndsWithItsSignIn(t *testing.T) {
	defer func(d time.Duration) { sseHeartbeat = d }(sseHeartbeat)
	sseHeartbeat = 20 * time.Millisecond
	_, h, _, _, _ := rememberTestServer(t)
	mine, other := newTestBrowser(t, h, "http"), newTestBrowser(t, h, "http")
	mine.login(false)
	other.login(false)
	code, tok := mine.do(http.MethodPost, "/api/tokens", `{"name":"script","scope":"write","password":"`+authTestPassword+`"}`)
	if code != http.StatusCreated {
		t.Fatalf("token = %d %v", code, tok)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	open := func(r *http.Request) <-chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.ServeHTTP(httptest.NewRecorder(), r.WithContext(ctx))
		}()
		return done
	}
	script := httptest.NewRequest(http.MethodGet, "http://localhost:8088/api/traffic/stream", nil)
	script.RemoteAddr = "192.0.2.20:4242"
	script.Header.Set("Authorization", "Bearer "+tok["token"].(string))
	otherOpen, scriptOpen := open(other.request(http.MethodGet, "/api/traffic/stream", "")), open(script)
	defer func() { cancel(); <-otherOpen; <-scriptOpen }()

	still := func(what string, done <-chan struct{}) {
		t.Helper()
		select {
		case <-done:
			t.Errorf("%s ended while it was still signed in", what)
		case <-time.After(150 * time.Millisecond):
		}
	}
	ended := func(what string, done <-chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Errorf("%s is still being served", what)
		}
	}
	still("the other browser's stream", otherOpen)
	still("the token's stream", scriptOpen)
	if code, out := mine.do(http.MethodPost, "/api/auth/signout-others", "{}"); code != http.StatusOK {
		t.Fatalf("signout-others = %d %v", code, out)
	} else {
		mine.csrf = out["csrf_token"].(string) // the browser that asked gets a new session
	}
	mineOpen := open(mine.request(http.MethodGet, "/api/traffic/stream", ""))
	defer func() { cancel(); <-mineOpen }()
	ended("the signed-out browser's stream", otherOpen)
	still("the token's stream", scriptOpen)
	if code, out := mine.do(http.MethodDelete, "/api/tokens/"+tok["id"].(string), ""); code != http.StatusOK && code != http.StatusNoContent {
		t.Fatalf("delete token = %d %v", code, out)
	}
	ended("the deleted token's stream", scriptOpen)
	still("this browser's own stream", mineOpen)
	if code, out := mine.do(http.MethodPost, "/api/auth/logout", "{}"); code != http.StatusOK && code != http.StatusNoContent {
		t.Fatalf("logout = %d %v", code, out)
	}
	ended("the stream after signing out", mineOpen)
}
