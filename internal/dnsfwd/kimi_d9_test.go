package dnsfwd

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestD9CacheDoesNotBypassCheckingDisabled(t *testing.T) {
	upstream := newD9UDPUpstream(t, func(query []byte) []byte {
		if query[3]&0x10 != 0 {
			return respondOK(query)
		}
		return testResponse(query, 2, nil, nil)
	})
	server := newD9Resolver(t, upstream.conn.LocalAddr().String(), nil)

	bypass := testQuery(1, "dnssec.example.com", 1, 1)
	bypass[3] |= 0x10
	msg, err := server.Resolve(context.Background(), bypass)
	if err != nil || msg[3]&0x0f != 0 {
		t.Fatalf("CD=1 query returned %x, %v", msg, err)
	}
	validated, err := server.Resolve(context.Background(), testQuery(2, "dnssec.example.com", 1, 1))
	if err != nil {
		t.Fatal(err)
	}
	if validated[3]&0x0f != 2 || upstream.calls.Load() != 2 {
		t.Fatalf("CD=0 query avoided upstream validation: rcode=%d calls=%d", validated[3]&0x0f, upstream.calls.Load())
	}
}

func TestD9CachedResponseMatchesQuestionCase(t *testing.T) {
	upstream := newD9UDPUpstream(t, respondOK)
	server := newD9Resolver(t, upstream.conn.LocalAddr().String(), nil)

	if _, err := server.Resolve(context.Background(), testQuery(1, "example.com", 1, 1)); err != nil {
		t.Fatal(err)
	}
	query := testQuery(2, "eXaMpLe.CoM", 1, 1)
	msg, err := server.Resolve(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	info, err := parseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg[dnsHeaderLen:info.questionEnd], query[dnsHeaderLen:info.questionEnd]) {
		t.Fatalf("cached question = %x, want caller's %x", msg[dnsHeaderLen:info.questionEnd], query[dnsHeaderLen:info.questionEnd])
	}
}

func TestD9NODATAUsesSOAMinimum(t *testing.T) {
	now := time.Unix(1000, 0)
	upstream := newD9UDPUpstream(t, func(query []byte) []byte {
		return testResponse(query, 0, nil, []testRR{testSOA("example.com", 60, 1)})
	})
	server := newD9Resolver(t, upstream.conn.LocalAddr().String(), func(cfg *Config) {
		cfg.Now = func() time.Time { return now }
	})

	if _, err := server.Resolve(context.Background(), testQuery(1, "host.example.com", 1, 1)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if _, err := server.Resolve(context.Background(), testQuery(2, "host.example.com", 1, 1)); err != nil {
		t.Fatal(err)
	}
	if calls := upstream.calls.Load(); calls != 2 {
		t.Fatalf("NODATA remained cached beyond SOA.MINIMUM: upstream calls=%d", calls)
	}
}

func TestD9WaiterSurvivesLeaderCancellation(t *testing.T) {
	started := make(chan struct{})
	var startedOnce sync.Once
	upstream := newD9UDPUpstream(t, func(query []byte) []byte {
		startedOnce.Do(func() { close(started) })
		time.Sleep(300 * time.Millisecond)
		return respondOK(query)
	})
	server := newD9Resolver(t, upstream.conn.LocalAddr().String(), func(cfg *Config) {
		cfg.CacheEntries = -1
	})

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	defer cancelLeader()
	leaderResult := make(chan error, 1)
	go func() {
		_, err := server.Resolve(leaderCtx, testQuery(1, "shared.example.com", 1, 1))
		leaderResult <- err
	}()
	<-started

	type result struct {
		msg []byte
		err error
	}
	waiterResult := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		msg, err := server.Resolve(ctx, testQuery(2, "shared.example.com", 1, 1))
		waiterResult <- result{msg: msg, err: err}
	}()
	waitFor(t, func() bool {
		server.mu.Lock()
		defer server.mu.Unlock()
		for _, flight := range server.flights {
			return flight.waiters == 1
		}
		return false
	})
	cancelLeader()
	if err := <-leaderResult; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader cancellation = %v", err)
	}
	waiter := <-waiterResult
	if waiter.err != nil || waiter.msg[3]&0x0f != 0 {
		t.Fatalf("independent waiter inherited leader cancellation: %x, %v", waiter.msg, waiter.err)
	}
}

type d9UDPUpstream struct {
	conn    net.PacketConn
	respond func([]byte) []byte
	calls   atomic.Int32
	wg      sync.WaitGroup
}

func newD9UDPUpstream(t *testing.T, respond func([]byte) []byte) *d9UDPUpstream {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &d9UDPUpstream{conn: conn, respond: respond}
	upstream.wg.Add(1)
	go upstream.serve()
	t.Cleanup(func() {
		_ = conn.Close()
		upstream.wg.Wait()
	})
	return upstream
}

func (u *d9UDPUpstream) serve() {
	defer u.wg.Done()
	buf := make([]byte, maxDNSBody)
	for {
		n, addr, err := u.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		u.calls.Add(1)
		if msg := u.respond(query); msg != nil {
			_, _ = u.conn.WriteTo(msg, addr)
		}
	}
}

func newD9Resolver(t *testing.T, addr string, adjust func(*Config)) *Server {
	t.Helper()
	cfg := Config{
		Listen:       "127.0.0.1:0",
		Upstreams:    []Upstream{{Tag: "d9", Type: "udp", Addr: addr}},
		Timeout:      2 * time.Second,
		CacheEntries: 16,
	}
	if adjust != nil {
		adjust(&cfg)
	}
	server, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server
}
