package server

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// A name that is not a file of the panel leaves nothing behind in the gzip cache. The route needs no
// session and the name is the client's choice, so an entry per name was memory anyone on the LAN
// could take, a megabyte a request.
func TestStaticCacheRemembersNothingForMissingFiles(t *testing.T) {
	ui := fstest.MapFS{
		"index.html": {Data: []byte("<html>" + strings.Repeat("panel ", 400) + "</html>")},
		"tiny.js":    {Data: []byte("1")},
	}
	c := newStaticGzipCache(ui)
	for i := 0; i < 50; i++ {
		if _, ok := c.get("nope-" + strconv.Itoa(i) + strings.Repeat("A", 4096)); ok {
			t.Fatal("a missing file was served from the cache")
		}
	}
	c.mu.RLock()
	n := len(c.m)
	c.mu.RUnlock()
	if n != 0 {
		t.Fatalf("the cache holds %d entries after 50 requests for missing files, want none", n)
	}
	// Files that exist are still remembered, whichever way they are served.
	if _, ok := c.get("index.html"); !ok {
		t.Error("index.html was not compressed")
	}
	if _, ok := c.get("tiny.js"); ok {
		t.Error("a file below the size worth compressing was served compressed")
	}
	c.mu.RLock()
	n = len(c.m)
	c.mu.RUnlock()
	if n != 2 {
		t.Errorf("the cache holds %d entries for the two real files, want 2", n)
	}
}

// The request log prints a bounded piece of the path.
func TestRequestLogCutsALongPath(t *testing.T) {
	sink := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(sink)
	defer log.SetOutput(prev)

	h := logRequests(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/"+strings.Repeat("A", 100_000), nil))
	if got := len(sink.String()); got > logPathMax+200 {
		t.Errorf("a 100 kB path wrote %d bytes of log, want about %d", got, logPathMax)
	}
	if !strings.Contains(sink.String(), "... 404 (") {
		t.Errorf("the cut is not marked: %q", sink.String())
	}
	// The method is the caller's as well: net/http takes any token for one.
	*sink = lockedBuffer{}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(strings.Repeat("M", 30_000), "/x", nil))
	if got := sink.String(); len(got) > 200 || !strings.Contains(got, "MMMM... /x 404 (") {
		t.Errorf("a 30 kB method wrote %d bytes of log: %.120q", len(got), got)
	}
}

// A login whose body never finishes arriving does not hold up anyone else's. The handlers read the
// body before they take the lock that serialises logins; reading it under the lock let one stalled
// connection keep the operator out.
func TestAuthLoginIsNotBlockedByAStalledBody(t *testing.T) {
	_, handler, _ := authTestServer(t)
	setupAuth(t, handler, false, nil)

	pr, pw := io.Pipe()
	stalled := httptest.NewRequest(http.MethodPost, "/api/auth/login", pr)
	stalled.Host = "localhost"
	stalled.RemoteAddr = "192.0.2.66:5000"
	stalled.ContentLength = 100
	stalledDone := make(chan struct{})
	go func() {
		defer close(stalledDone)
		handler.ServeHTTP(httptest.NewRecorder(), stalled)
	}()
	if _, err := pw.Write([]byte(`{"user`)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // let the stalled request reach its body read

	good := `{"username":"` + authTestUser + `","password":"` + authTestPassword + `"}`
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- authRequest(t, handler, http.MethodPost, "/api/auth/login", good, nil, "", false) }()
	select {
	case resp := <-done:
		if resp.Code != http.StatusOK {
			t.Errorf("the operator's login = %d %s, want 200", resp.Code, resp.Body.String())
		}
	case <-time.After(15 * time.Second):
		t.Error("the operator's login waited behind a stalled one")
	}
	_ = pw.Close()
	<-stalledDone
}

// The stalled-body buffer changes nothing about what a credential may be: a body over the size
// limit is still refused.
func TestAuthLoginStillRefusesAnOversizedBody(t *testing.T) {
	_, handler, _ := authTestServer(t)
	setupAuth(t, handler, false, nil)
	huge := `{"username":"` + authTestUser + `","password":"` + authTestPassword + `","pad":"` +
		string(bytes.Repeat([]byte("x"), authCredentialMaxBytes*2)) + `"}`
	if resp := authRequest(t, handler, http.MethodPost, "/api/auth/login", huge, nil, "", false); resp.Code == http.StatusOK {
		t.Errorf("an oversized login body was accepted: %d", resp.Code)
	}
}
