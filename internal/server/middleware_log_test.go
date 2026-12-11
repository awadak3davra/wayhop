package server

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// lockedBuffer is a log sink other goroutines of the package's tests may write to meanwhile.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The request log runs before authentication, so the path in it is whatever a client on the LAN
// sent. A percent-encoded newline must not start a line of the client's own, and an encoded ESC
// must not reach the terminal that reads the log.
func TestRequestLogKeepsThePathEscaped(t *testing.T) {
	sink := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(sink)
	defer log.SetOutput(prev)

	h := logRequests(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	forged := "2026/01/01 00:00:00 POST /api/auth/login 200 (1ms)"
	req := httptest.NewRequest(http.MethodGet, "/api/nope%0a"+strings.ReplaceAll(forged, " ", "%20")+"%1b[31m", nil)
	h.ServeHTTP(httptest.NewRecorder(), req)

	var line string
	for _, l := range strings.Split(sink.String(), "\n") {
		if strings.Contains(l, "/api/nope") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("the 404 was not logged: %q", sink.String())
	}
	if !strings.Contains(line, "%0a") || !strings.Contains(line, "%1b") || !strings.Contains(line, " 404 (") {
		t.Errorf("logged %q, want the whole request on one line with the path still escaped", line)
	}
	if strings.ContainsAny(sink.String(), "\x1b") {
		t.Errorf("an escape byte reached the log: %q", sink.String())
	}
	for _, l := range strings.Split(sink.String(), "\n") {
		if strings.HasPrefix(l, "2026/01/01 00:00:00") {
			t.Errorf("the client wrote its own log line: %q", l)
		}
	}
}

// An ordinary path is logged as it always was.
func TestRequestLogLeavesPlainPathsAlone(t *testing.T) {
	sink := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(sink)
	defer log.SetOutput(prev)

	h := logRequests(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/endpoints/vless-198.51.100.7-443", nil))
	if !strings.Contains(sink.String(), "POST /api/endpoints/vless-198.51.100.7-443 204 (") {
		t.Errorf("logged %q", sink.String())
	}
}
