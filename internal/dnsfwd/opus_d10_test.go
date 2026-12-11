package dnsfwd

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type opusD10Upstream struct {
	conn    net.PacketConn
	respond func([]byte) []byte
	calls   atomic.Int32
	wg      sync.WaitGroup
}

func newOpusD10Upstream(t *testing.T, respond func([]byte) []byte) *opusD10Upstream {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &opusD10Upstream{conn: conn, respond: respond}
	u.wg.Add(1)
	go func() {
		defer u.wg.Done()
		buf := make([]byte, maxDNSBody)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			u.calls.Add(1)
			if msg := respond(append([]byte(nil), buf[:n]...)); msg != nil {
				_, _ = conn.WriteTo(msg, addr)
			}
		}
	}()
	t.Cleanup(func() { _ = conn.Close(); u.wg.Wait() })
	return u
}

func newOpusD10Server(t *testing.T, addr string, now func() time.Time) *Server {
	t.Helper()
	s, err := New(Config{
		Listen:       "127.0.0.1:0",
		Upstreams:    []Upstream{{Tag: "d10", Type: "udp", Addr: addr}},
		Timeout:      2 * time.Second,
		CacheEntries: 16,
		Now:          now,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// The leader's own answer is returned as the upstream echoed it. validResponse accepts an echo that
// differs in case, so a 0x20-checking client gets a question it did not ask, on the cold path only:
// the cache and waiter paths now restore the caller's spelling, the leader path does not.
func TestOpusD10LeaderAnswerKeepsUpstreamQuestionCase(t *testing.T) {
	up := newOpusD10Upstream(t, func(q []byte) []byte {
		lower := append([]byte(nil), q...)
		info, err := parseQuery(q)
		if err != nil {
			return nil
		}
		copy(lower[dnsHeaderLen:info.questionEnd], lowerASCII(q[dnsHeaderLen:info.questionEnd]))
		return respondOK(lower)
	})
	s := newOpusD10Server(t, up.conn.LocalAddr().String(), nil)
	query := testQuery(7, "eXaMpLe.CoM", 1, 1)
	msg, err := s.Resolve(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := parseQuery(query)
	if !bytes.Equal(msg[dnsHeaderLen:info.questionEnd], query[dnsHeaderLen:info.questionEnd]) {
		t.Fatalf("leader answer question = %q, want caller's %q",
			msg[dnsHeaderLen:info.questionEnd], query[dnsHeaderLen:info.questionEnd])
	}
}

// RFC 2308 section 5: a negative answer without an SOA is not cached. NXDOMAIN already follows it;
// a NOERROR with no answer and only NS in authority (NODATA without SOA, or a referral an upstream
// gives an RD=0 query, RD not being in the key) is cached for the NS TTL, up to MaxTTL (a day).
func TestOpusD10NODATAWithoutSOAIsCached(t *testing.T) {
	now := time.Unix(1000, 0)
	up := newOpusD10Upstream(t, func(q []byte) []byte {
		ns := testRR{name: "example.com", typ: 2, ttl: 3600, data: testName("ns.example.com")}
		return testResponse(q, 0, nil, []testRR{ns})
	})
	s := newOpusD10Server(t, up.conn.LocalAddr().String(), func() time.Time { return now })
	if _, err := s.Resolve(context.Background(), testQuery(1, "host.example.com", 28, 1)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Minute)
	if _, err := s.Resolve(context.Background(), testQuery(2, "host.example.com", 28, 1)); err != nil {
		t.Fatal(err)
	}
	if c := up.calls.Load(); c != 2 {
		t.Fatalf("SOA-less negative answer served from cache 30 min later: upstream calls=%d", c)
	}
}
