package dnsfwd

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// An upstream that answers SERVFAIL for some names is up: the next upstream answers those, and the
// first is still asked for the rest.
func TestServFailDoesNotTakeAnUpstreamDown(t *testing.T) {
	first := &fakeExchanger{handler: func(_ context.Context, q []byte, _ int) ([]byte, error) {
		return testResponse(q, 2, nil, nil), nil
	}}
	second := &fakeExchanger{}
	s := newCoreServer(t, coreConfig(2), first, second)
	for i := 0; i < 6; i++ {
		msg, err := s.Resolve(context.Background(), testQuery(uint16(i), fmt.Sprintf("n%d.example.com", i), 1, 1))
		if err != nil || msg[3]&0x0f != 0 {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	if first.callCount() != 6 {
		t.Fatalf("the SERVFAIL upstream was skipped: %d calls", first.callCount())
	}
	if s.Stats().PerUpstream["u0"].Down {
		t.Fatal("SERVFAIL marked the upstream down")
	}
}

// The cache keeps to its byte budget whatever the entry count allows.
func TestCacheByteBudget(t *testing.T) {
	big := make([]testRR, 0, 40)
	for i := 0; i < 40; i++ {
		big = append(big, testA("example.com", 300))
	}
	fake := &fakeExchanger{handler: func(_ context.Context, q []byte, _ int) ([]byte, error) {
		return testResponse(q, 0, big, nil), nil
	}}
	cfg := coreConfig(1)
	cfg.CacheEntries = 10000
	cfg.CacheBytes = 4096
	s := newCoreServer(t, cfg, fake)
	for i := 0; i < 50; i++ {
		if _, err := s.Resolve(context.Background(), testQuery(uint16(i), fmt.Sprintf("b%d.example.com", i), 1, 1)); err != nil {
			t.Fatal(err)
		}
	}
	s.mu.Lock()
	used, n := s.cacheBytes, len(s.cache)
	s.mu.Unlock()
	if used > cfg.CacheBytes || n == 0 || n >= 50 {
		t.Fatalf("cache holds %d entries, %d bytes, budget %d", n, used, cfg.CacheBytes)
	}
}

// A burst of DoT queries is carried by several connections instead of timing out behind one.
func TestTLSExchangerCarriesABurst(t *testing.T) {
	certificate, pool := testCertificate(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					q, err := rtReadFrame(c)
					if err != nil {
						return
					}
					time.Sleep(150 * time.Millisecond) // a slow upstream
					if rtWriteFrame(c, respondOK(q)) != nil {
						return
					}
				}
			}(conn)
		}
	}()
	oldRoots := testRootCAs
	testRootCAs = pool
	defer func() { testRootCAs = oldRoots }()
	ex, err := newExchanger(Upstream{Type: "tls", Addr: listener.Addr().String(), SNI: "localhost"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()
	var wg sync.WaitGroup
	errs := make(chan error, dotConns)
	for i := 0; i < dotConns; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
			defer cancel()
			_, err := ex.Exchange(ctx, testQuery(uint16(i), "example.com", 1, 1))
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("a query of the burst failed: %v", err)
		}
	}
}

func rtReadFrame(c net.Conn) ([]byte, error) {
	var h [2]byte
	if _, err := c.Read(h[:1]); err != nil {
		return nil, err
	}
	if _, err := c.Read(h[1:]); err != nil {
		return nil, err
	}
	n := int(h[0])<<8 | int(h[1])
	buf := make([]byte, n)
	for got := 0; got < n; {
		m, err := c.Read(buf[got:])
		if err != nil {
			return nil, err
		}
		got += m
	}
	return buf, nil
}

func rtWriteFrame(c net.Conn, msg []byte) error {
	_, err := c.Write(append([]byte{byte(len(msg) >> 8), byte(len(msg))}, msg...))
	return err
}

// The handler answers before the cache and the upstreams; declining falls through to them.
func TestHandlerRunsFirst(t *testing.T) {
	fake := &fakeExchanger{}
	cfg := coreConfig(1)
	cfg.CacheEntries = 16
	cfg.Handler = func(_ context.Context, q []byte) ([]byte, bool) {
		info, err := parseQuery(q)
		if err != nil || !strings.HasPrefix(wireNameString(string(info.qname)), "mine.") {
			return nil, false
		}
		return testResponse(q, 3, nil, nil), true
	}
	s := newCoreServer(t, cfg, fake)
	msg, err := s.Resolve(context.Background(), testQuery(7, "mine.example.com", 1, 1))
	if err != nil || msg[3]&0x0f != 3 || fake.callCount() != 0 {
		t.Fatalf("handled query reached the upstream or lost its reply: %v %d", err, fake.callCount())
	}
	if _, err := s.Resolve(context.Background(), testQuery(8, "other.example.com", 1, 1)); err != nil || fake.callCount() != 1 {
		t.Fatalf("declined query did not go upstream: %v %d", err, fake.callCount())
	}
}
