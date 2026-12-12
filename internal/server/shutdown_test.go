package server

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wayhop/internal/traffic"
)

// TestShutdown_EndsOpenTrafficStream is the regression for the daemon outliving procd's stop
// timeout: an open dashboard's /api/traffic/stream held http.Server.Shutdown for its whole deadline,
// because Shutdown does not cancel request contexts and the stream only ended on client disconnect.
// With BeginShutdown registered, Shutdown returns promptly and without a deadline error.
func TestShutdown_EndsOpenTrafficStream(t *testing.T) {
	s := &Server{hub: traffic.NewHub(10)}
	s.hub.Push(traffic.Sample{T: 1, Up: 10, Down: 20})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: http.HandlerFunc(s.handleTrafficStream)}
	hs.RegisterOnShutdown(s.BeginShutdown)
	go func() { _ = hs.Serve(ln) }()

	resp, err := http.Get("http://" + ln.Addr().String() + "/api/traffic/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// The backfill frame proves the handler is inside its stream loop before shutdown begins.
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "data: ") {
		t.Fatalf("first frame = %q, %v", line, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := hs.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown with an open stream: %v (after %v)", err, time.Since(start))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Shutdown took %v; the stream held the drain", d)
	}
}

// TestStreamContext_CancelledOnShutdown covers the netdiag stream's context: it ends when shutdown
// begins, it ends with the request, and a BeginShutdown before or twice is harmless.
func TestStreamContext_CancelledOnShutdown(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/netdiag/stream", nil)
	ctx, stop := s.streamContext(req)
	defer stop()
	select {
	case <-ctx.Done():
		t.Fatal("stream context done before shutdown")
	default:
	}
	s.BeginShutdown()
	s.BeginShutdown() // idempotent: a second close would panic
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("stream context not cancelled by BeginShutdown")
	}
	// A stream started after shutdown began is done at once.
	late, stopLate := s.streamContext(req)
	defer stopLate()
	select {
	case <-late.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("a stream opened during shutdown was not cancelled")
	}

	// Without shutdown, the request's own cancellation still ends it.
	s2 := &Server{}
	rctx, rcancel := context.WithCancel(context.Background())
	c2, stop2 := s2.streamContext(req.WithContext(rctx))
	defer stop2()
	rcancel()
	select {
	case <-c2.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("stream context not cancelled with its request")
	}
}
