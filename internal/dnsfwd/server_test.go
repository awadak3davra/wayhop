package dnsfwd

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUpstreamOrderFallbackAndFinalSERVFAIL(t *testing.T) {
	f0 := &fakeExchanger{results: []fakeResult{{err: errors.New("dial failed")}}}
	f1 := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		return testResponse(query, 2, nil, nil), nil
	}}
	f2 := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		return testResponse(query, 5, nil, nil), nil
	}}
	f3 := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		return respondOK(query), nil
	}}
	s := newCoreServer(t, coreConfig(4), f0, f1, f2, f3)
	msg, err := s.Resolve(context.Background(), testQuery(0x2222, "example.com", 1, 1))
	if err != nil {
		t.Fatal(err)
	}
	if msg[3]&0x0f != 0 || binary.BigEndian.Uint16(msg[:2]) != 0x2222 {
		t.Fatalf("unexpected final response: %x", msg[:4])
	}
	for i, fake := range []*fakeExchanger{f0, f1, f2, f3} {
		if fake.callCount() != 1 {
			t.Fatalf("upstream %d calls = %d, want 1", i, fake.callCount())
		}
	}
	stats := s.Stats()
	if stats.PerUpstream["u0"].Failed != 1 || stats.PerUpstream["u1"].Failed != 1 || stats.PerUpstream["u2"].Failed != 1 || stats.PerUpstream["u3"].OK != 1 {
		t.Fatalf("unexpected per-upstream stats: %+v", stats.PerUpstream)
	}

	bad0 := &fakeExchanger{results: []fakeResult{{err: errors.New("failed")}}}
	bad1 := &fakeExchanger{results: []fakeResult{{err: errors.New("failed")}}}
	failed := newCoreServer(t, coreConfig(2), bad0, bad1)
	msg, err = failed.Resolve(context.Background(), testQuery(0x3333, "example.com", 1, 1))
	if err != nil {
		t.Fatal(err)
	}
	if msg[3]&0x0f != 2 || binary.BigEndian.Uint16(msg[:2]) != 0x3333 {
		t.Fatalf("all-failed response = %x, want SERVFAIL", msg[:4])
	}
	if got := failed.Stats(); got.Failures != 1 || got.ServFail != 1 {
		t.Fatalf("failure stats = %+v", got)
	}
}

func TestBreakerSkipBackoffAllDownAndReset(t *testing.T) {
	now := time.Unix(3000, 0)
	failing := &fakeExchanger{results: []fakeResult{{err: errors.New("unavailable")}}}
	working := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		return respondOK(query), nil
	}}
	cfg := coreConfig(2)
	cfg.Now = func() time.Time { return now }
	s := newCoreServer(t, cfg, failing, working)
	for i := 0; i < 3; i++ {
		if _, err := s.Resolve(context.Background(), testQuery(uint16(i+1), fmt.Sprintf("q%d.example.com", i), 1, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if !s.Stats().PerUpstream["u0"].Down {
		t.Fatal("breaker did not open after three failures")
	}
	_, _ = s.Resolve(context.Background(), testQuery(4, "skip.example.com", 1, 1))
	if failing.callCount() != 3 {
		t.Fatal("open breaker upstream was not skipped")
	}
	now = now.Add(31 * time.Second)
	_, _ = s.Resolve(context.Background(), testQuery(5, "retry.example.com", 1, 1))
	if failing.callCount() != 4 {
		t.Fatal("breaker did not retry after 30 seconds")
	}
	now = now.Add(59 * time.Second)
	_, _ = s.Resolve(context.Background(), testQuery(6, "backoff.example.com", 1, 1))
	if failing.callCount() != 4 {
		t.Fatal("breaker backoff did not double")
	}
	now = now.Add(2 * time.Second)
	_, _ = s.Resolve(context.Background(), testQuery(7, "retry2.example.com", 1, 1))
	if failing.callCount() != 5 {
		t.Fatal("breaker did not retry after doubled backoff")
	}

	all0 := &fakeExchanger{results: []fakeResult{{err: errors.New("down")}}}
	all1 := &fakeExchanger{results: []fakeResult{{err: errors.New("down")}}}
	all := newCoreServer(t, coreConfig(2), all0, all1)
	for i := 0; i < 4; i++ {
		msg, err := all.Resolve(context.Background(), testQuery(uint16(i+20), fmt.Sprintf("all%d.example.com", i), 1, 1))
		if err != nil || msg[3]&0x0f != 2 {
			t.Fatalf("all-down exchange returned %x, %v", msg, err)
		}
	}
	if all0.callCount() != 4 || all1.callCount() != 4 {
		t.Fatalf("all-down query skipped an upstream: %d, %d", all0.callCount(), all1.callCount())
	}

	reset := &fakeExchanger{handler: func(_ context.Context, query []byte, index int) ([]byte, error) {
		if index < 2 || index >= 3 {
			return nil, errors.New("failure")
		}
		return respondOK(query), nil
	}}
	resetServer := newCoreServer(t, coreConfig(1), reset)
	for i := 0; i < 5; i++ {
		_, _ = resetServer.Resolve(context.Background(), testQuery(uint16(i+40), fmt.Sprintf("r%d.example.com", i), 1, 1))
	}
	if resetServer.Stats().PerUpstream["u0"].Down {
		t.Fatal("two failures after a success reopened the breaker")
	}
}

func TestBreakerBackoffCap(t *testing.T) {
	now := time.Unix(4000, 0)
	up := &upstreamState{nextBackoff: 30 * time.Second}
	s := &Server{now: func() time.Time { return now }}
	for i := 0; i < 8; i++ {
		s.recordFailure(up, errors.New("failed"), true)
		now = up.downUntil
	}
	if up.nextBackoff != 5*time.Minute {
		t.Fatalf("next backoff = %v, want 5m", up.nextBackoff)
	}
}

func TestInflightDedupAndLimit(t *testing.T) {
	release := make(chan struct{})
	fake := &fakeExchanger{handler: func(ctx context.Context, query []byte, _ int) ([]byte, error) {
		select {
		case <-release:
			return respondOK(query), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	s := newCoreServer(t, coreConfig(1), fake)
	const callers = 8
	responses := make(chan []byte, callers)
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		go func(id int) {
			msg, err := s.Resolve(context.Background(), testQuery(uint16(100+id), "Example.COM", 1, 1))
			responses <- msg
			errs <- err
		}(i)
	}
	waitFor(t, func() bool { return fake.callCount() == 1 })
	waitFor(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, current := range s.flights {
			return current.waiters == callers-1
		}
		return false
	})
	close(release)
	for i := 0; i < callers; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
		msg := <-responses
		if msg[3]&0x0f != 0 {
			t.Fatalf("deduplicated response = %x", msg[:4])
		}
	}
	if fake.callCount() != 1 {
		t.Fatalf("dedup used %d upstream calls", fake.callCount())
	}

	blocked := make(chan struct{})
	limitedFake := &fakeExchanger{handler: func(ctx context.Context, query []byte, _ int) ([]byte, error) {
		select {
		case <-blocked:
			return respondOK(query), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	cfg := coreConfig(1)
	cfg.MaxInflight = 1
	limited := newCoreServer(t, cfg, limitedFake)
	done := make(chan error, 1)
	go func() {
		_, err := limited.Resolve(context.Background(), testQuery(1, "one.example.com", 1, 1))
		done <- err
	}()
	waitFor(t, func() bool { return limitedFake.callCount() == 1 })
	msg, err := limited.Resolve(context.Background(), testQuery(2, "two.example.com", 1, 1))
	if err != nil || msg[3]&0x0f != 2 {
		t.Fatalf("over-limit response = %x, %v", msg, err)
	}
	if limitedFake.callCount() != 1 {
		t.Fatal("over-limit query started another exchange")
	}
	close(blocked)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestResponseValidationAndIDRewrite(t *testing.T) {
	tests := []struct {
		name   string
		mutate func([]byte, queryInfo) []byte
	}{
		{"QR zero", func(msg []byte, _ queryInfo) []byte { msg[2] &^= 0x80; return msg }},
		{"wrong name", func(msg []byte, _ queryInfo) []byte { msg[13] = 'z'; return msg }},
		{"wrong qtype", func(msg []byte, info queryInfo) []byte {
			binary.BigEndian.PutUint16(msg[info.questionEnd-4:info.questionEnd-2], 28)
			return msg
		}},
		{"wrong qclass", func(msg []byte, info queryInfo) []byte {
			binary.BigEndian.PutUint16(msg[info.questionEnd-2:info.questionEnd], 3)
			return msg
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			invalid := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
				msg := respondOK(query)
				info, _ := parseQuery(query)
				return test.mutate(msg, info), nil
			}}
			valid := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
				return respondOK(query), nil
			}}
			s := newCoreServer(t, coreConfig(2), invalid, valid)
			msg, err := s.Resolve(context.Background(), testQuery(0x5151, "example.com", 1, 1))
			if err != nil || msg[3]&0x0f != 0 || valid.callCount() != 1 {
				t.Fatalf("validation fallback returned %x, %v", msg, err)
			}
		})
	}

	fake := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		msg := respondOK(query)
		msg[13] = 'E'
		binary.BigEndian.PutUint16(msg[:2], 0xffff)
		return msg, nil
	}}
	s := newCoreServer(t, coreConfig(1), fake)
	msg, err := s.Resolve(context.Background(), testQuery(0x6161, "example.com", 1, 1))
	if err != nil || binary.BigEndian.Uint16(msg[:2]) != 0x6161 {
		t.Fatalf("case-insensitive response or ID rewrite failed: %x, %v", msg, err)
	}
}

func TestUDPAndTCPListenerRoundTrip(t *testing.T) {
	fake := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		return respondOK(query), nil
	}}
	s := newCoreServer(t, coreConfig(1), fake)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	udpAddr, tcpAddr := s.Addr()
	if portOf(udpAddr) != portOf(tcpAddr) {
		t.Fatalf("UDP and TCP ports differ: %v, %v", udpAddr, tcpAddr)
	}
	udp, err := net.Dial("udp", udpAddr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	query := testQuery(0x1010, "example.com", 1, 1)
	if _, err := udp.Write(query); err != nil {
		t.Fatal(err)
	}
	_ = udp.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, maxDNSBody)
	n, err := udp.Read(buf)
	if err != nil || !validResponse(mustQueryInfo(t, query), buf[:n]) {
		t.Fatalf("UDP round trip: %x, %v", buf[:n], err)
	}

	tcp, err := net.Dial("tcp", tcpAddr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	for i := 0; i < 3; i++ {
		query := testQuery(uint16(0x1100+i), "example.com", 1, 1)
		writeFrame(t, tcp, query)
		msg := readFrame(t, tcp)
		if binary.BigEndian.Uint16(msg[:2]) != uint16(0x1100+i) {
			t.Fatalf("TCP response %d has wrong ID", i)
		}
	}
}

func TestUDPTruncationEDNSAndOversizeQuery(t *testing.T) {
	fake := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		info, _ := parseQuery(query)
		size := 1000
		if wireNameString(info.qname) == "huge.example.com." {
			size = 5000
		}
		rr := testRR{name: strings.TrimSuffix(wireNameString(info.qname), "."), typ: 16, ttl: 60, data: make([]byte, size)}
		return testResponse(query, 0, []testRR{rr}, nil), nil
	}}
	s := newCoreServer(t, coreConfig(1), fake)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	udpAddr, _ := s.Addr()
	conn, err := net.Dial("udp", udpAddr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, 8192)
	for _, test := range []struct {
		name      string
		query     []byte
		truncated bool
	}{
		{"plain", testQuery(1, "example.com", 1, 1), true},
		{"large EDNS", testQueryEDNS(2, "example.com", 4096, false), false},
		{"EDNS capped", testQueryEDNS(3, "huge.example.com", 65535, false), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := conn.Write(test.query); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			msg := buf[:n]
			if got := msg[2]&0x02 != 0; got != test.truncated {
				t.Fatalf("TC = %v, want %v (length %d)", got, test.truncated, n)
			}
			if test.truncated {
				info, _ := parseQuery(test.query)
				if n != info.questionEnd || binary.BigEndian.Uint16(msg[6:8]) != 0 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
					t.Fatalf("truncated response is not header plus question: %d bytes", n)
				}
			}
		})
	}

	oversize := make([]byte, maxUDPQuery+1)
	copy(oversize, testQuery(99, "example.com", 1, 1))
	if _, err := conn.Write(oversize); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("oversize UDP query received a response")
	}
}

func TestTCPConnectionLimitAndIdleTimeout(t *testing.T) {
	fake := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		return respondOK(query), nil
	}}
	s := newCoreServer(t, coreConfig(1), fake)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	_, addr := s.Addr()
	connections := make([]net.Conn, 0, maxTCPConnections+1)
	defer func() {
		for _, conn := range connections {
			_ = conn.Close()
		}
	}()
	for i := 0; i < maxTCPConnections; i++ {
		conn, err := net.Dial("tcp", addr.String())
		if err != nil {
			t.Fatal(err)
		}
		connections = append(connections, conn)
	}
	waitFor(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.conns) == maxTCPConnections
	})
	extra, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	connections = append(connections, extra)
	writeFrame(t, extra, testQuery(0x7070, "example.com", 1, 1))
	_ = extra.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var header [2]byte
	if _, err := io.ReadFull(extra, header[:]); err == nil {
		t.Fatal("65th TCP connection was served above the limit")
	}
	_ = connections[0].Close()
	_ = extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(extra, header[:]); err != nil {
		t.Fatalf("queued connection was not served after a slot opened: %v", err)
	}
	size := binary.BigEndian.Uint16(header[:])
	msg := make([]byte, size)
	if _, err := io.ReadFull(extra, msg); err != nil {
		t.Fatal(err)
	}

	_ = connections[1].Close()
	waitFor(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.conns) == maxTCPConnections-1
	})
	idle, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	_ = idle.SetReadDeadline(time.Now().Add(12 * time.Second))
	start := time.Now()
	if _, err := idle.Read(header[:]); err == nil {
		t.Fatal("idle TCP connection remained open")
	}
	if time.Since(start) < 9*time.Second {
		t.Fatal("idle TCP connection closed before the 10 second timeout")
	}
}

func TestCloseCancelsAndJoins(t *testing.T) {
	before := runtime.NumGoroutine()
	started := make(chan struct{})
	fake := &fakeExchanger{handler: func(ctx context.Context, _ []byte, _ int) ([]byte, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	s := newCoreServer(t, coreConfig(1), fake)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	_, tcpAddr := s.Addr()
	conn, err := net.Dial("tcp", tcpAddr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	result := make(chan error, 1)
	go func() {
		_, err := s.Resolve(context.Background(), testQuery(1, "example.com", 1, 1))
		result <- err
	}()
	<-started
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("in-flight Resolve error = %v", err)
	}
	if _, err := s.Resolve(context.Background(), testQuery(2, "example.com", 1, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Resolve after Close = %v", err)
	}
	fake.mu.Lock()
	closed := fake.closed
	fake.mu.Unlock()
	if closed != 1 {
		t.Fatalf("exchanger Close calls = %d", closed)
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before+1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before+1 {
		t.Fatalf("goroutines leaked: before=%d after=%d", before, after)
	}
}

func TestConcurrentStatsRace(t *testing.T) {
	fake := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		return respondOK(query), nil
	}}
	cfg := coreConfig(1)
	cfg.CacheEntries = 64
	s := newCoreServer(t, cfg, fake)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				_, _ = s.Resolve(context.Background(), testQuery(uint16(i), fmt.Sprintf("w%d.example.com", worker), 1, 1))
				_ = s.Stats()
			}
		}(worker)
	}
	wg.Wait()
	stats := s.Stats()
	if stats.Queries != 800 || stats.PerUpstream["u0"].OK != 8 {
		t.Fatalf("concurrent stats = %+v", stats)
	}
}

func mustQueryInfo(t *testing.T, query []byte) queryInfo {
	t.Helper()
	info, err := parseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func writeFrame(t *testing.T, conn net.Conn, msg []byte) {
	t.Helper()
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(msg)))
	if _, err := conn.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
}

func readFrame(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		t.Fatal(err)
	}
	msg := make([]byte, binary.BigEndian.Uint16(header[:]))
	if _, err := io.ReadFull(conn, msg); err != nil {
		t.Fatal(err)
	}
	return msg
}
