package server

import (
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// refused reports whether the listener closed c without serving it: a read ends at once.
func refused(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := c.Read(make([]byte, 1))
	return err == io.EOF || (err != nil && !isTimeout(err))
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// lanClient counts the test's own connections as one LAN client's. A real listener's peers here are
// all 127.0.0.1, which the limiter keeps outside the total.
func lanClient(net.Addr) (string, string, bool) { return "192.0.2.10", "", false }

// One client cannot hold more than its share of the panel's connections: the one over the bound is
// closed as it arrives, and a slot comes back when a connection closes.
func TestLimitConnsBoundsOneClient(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &connLimiter{Listener: inner, perClient: map[string]int{}, maxPerClient: 3, maxTotal: 100, key: lanClient}
	defer l.Close()
	accepted := make(chan net.Conn, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	var held []net.Conn
	for i := 0; i < 3; i++ {
		dial()
		select {
		case c := <-accepted:
			held = append(held, c)
		case <-time.After(5 * time.Second):
			t.Fatalf("connection %d was not accepted", i+1)
		}
	}
	over := dial()
	if !refused(over) {
		t.Fatal("a fourth connection from the same client was served")
	}
	select {
	case <-accepted:
		t.Fatal("the connection over the bound reached the server")
	default:
	}
	// A closed connection gives its slot back, also when it is closed twice.
	_ = held[0].Close()
	_ = held[0].Close()
	dial()
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("no slot came back after a connection closed")
	}
	l.mu.Lock()
	total, mine := l.total, l.perClient["192.0.2.10"]
	l.mu.Unlock()
	if total != 3 || mine != 3 {
		t.Errorf("counts after the close and the new connection: total %d, client %d, want 3 and 3", total, mine)
	}
}

// The total bound holds whatever the addresses are.
func TestLimitConnsBoundsTheTotal(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &connLimiter{Listener: inner, perClient: map[string]int{}, maxPerClient: 100, maxTotal: 2, key: lanClient}
	defer l.Close()
	accepted := make(chan net.Conn, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for i := 0; i < 2; i++ {
		if _, err := net.Dial("tcp", inner.Addr().String()); err != nil {
			t.Fatal(err)
		}
		<-accepted
	}
	c, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if !refused(c) {
		t.Error("a connection over the total bound was served")
	}
}

// scriptedListener hands out connections that claim the given peer addresses, then ends.
type scriptedListener struct {
	net.Listener
	peers []string
	next  int
}

type scriptedConn struct {
	net.Conn
	peer   scriptedAddr
	closed bool
}

type scriptedAddr string

func (a scriptedAddr) Network() string { return "tcp" }
func (a scriptedAddr) String() string  { return string(a) }

func (c *scriptedConn) RemoteAddr() net.Addr { return c.peer }
func (c *scriptedConn) Close() error         { c.closed = true; return nil }

func (l *scriptedListener) Accept() (net.Conn, error) {
	if l.next >= len(l.peers) {
		return nil, net.ErrClosed
	}
	l.next++
	return &scriptedConn{peer: scriptedAddr(l.peers[l.next-1])}, nil
}

// served runs the limiter over peers and returns the peer of every connection it let through.
func served(l *connLimiter, peers ...string) []string {
	l.Listener = &scriptedListener{peers: peers}
	var out []string
	for {
		c, err := l.Accept()
		if err != nil {
			return out
		}
		out = append(out, c.RemoteAddr().String())
	}
}

// An IPv6 host has a whole /64 to pick addresses from: counted per address alone, eight addresses
// were enough to take the whole total. So a /64 has a share of its own above the per-address one. It
// is a larger share, not the same one: a LAN is one /64, and with every IPv6 client of it in one
// per-address share a single host's idle connections kept all the others out. A link-local peer's
// zone is no part of its address.
func TestLimitConnsBoundsAnIPv6PrefixAboveItsAddresses(t *testing.T) {
	l := &connLimiter{perClient: map[string]int{}, maxPerClient: 2, maxPerPrefix: 5, maxTotal: 100}
	got := served(l,
		"[2001:db8:1::1]:5001", "[2001:db8:1::1]:5002", "[2001:db8:1::1]:5003", // one address: two, the third refused
		"[2001:db8:1::2]:5004", "[2001:db8:1::2]:5005", // a second address of the /64 is not kept out by the first
		"[2001:db8:1:0:aaaa::3]:5006",                                           // the /64 now holds five
		"[2001:db8:1::4]:5007",                                                  // the /64's share is taken: in at the cost of a host that holds two
		"[2001:db8:2::1]:5008",                                                  // another /64
		"[fe80::1%br-lan]:5009", "[fe80::1%br-lan]:5010", "[fe80::1%eth0]:5011", // the zone is not the address
		"192.0.2.1:5012", "192.0.2.2:5013", "192.0.2.1:5014", "192.0.2.1:5015") // IPv4: per address only
	want := "[2001:db8:1::1]:5001 [2001:db8:1::1]:5002 [2001:db8:1::2]:5004 [2001:db8:1::2]:5005 " +
		"[2001:db8:1:0:aaaa::3]:5006 [2001:db8:1::4]:5007 [2001:db8:2::1]:5008 [fe80::1%br-lan]:5009 [fe80::1%br-lan]:5010 " +
		"192.0.2.1:5012 192.0.2.2:5013 192.0.2.1:5014"
	if strings.Join(got, " ") != want {
		t.Fatalf("served\n %v\nwant\n %s", got, want)
	}
	if n := l.perPrefix["2001:db8:1::/64"]; n != 5 {
		t.Errorf("the /64 holds %d, want 5 (%v)", n, l.perPrefix)
	}
}

// With the real bounds: one /64 can hold half the total and no more, so IPv4 and other prefixes keep
// the rest, and a second host of the same /64 is served while the first sits on its full share.
func TestLimitConnsOnePrefixLeavesHalfTheTotal(t *testing.T) {
	l := &connLimiter{perClient: map[string]int{}, maxPerClient: maxConnsPerClient, maxTotal: maxConnsTotal}
	var peers []string
	for i := 0; i < maxConnsPerClient+5; i++ { // one host on one address
		peers = append(peers, "[2001:db8:1::1]:"+strconv.Itoa(1000+i))
	}
	peers = append(peers, "[2001:db8:1::2]:2000") // another host of the LAN
	for a := 3; a < 20; a++ {                     // the first host on many addresses
		for i := 0; i < maxConnsPerClient; i++ {
			peers = append(peers, "[2001:db8:1::"+strconv.FormatInt(int64(a), 16)+"]:"+strconv.Itoa(3000+i))
		}
	}
	peers = append(peers, "192.0.2.1:4000", "[2001:db8:2::1]:4001")
	got := served(l, peers...)
	if n := l.perPrefix["2001:db8:1::/64"]; n != maxConnsTotal/2 {
		t.Errorf("one /64 holds %d connections, want its share of %d", n, maxConnsTotal/2)
	}
	if l.perClient["2001:db8:1::2"] != 1 {
		t.Errorf("the second host holds %d, want its 1 whatever the first one does", l.perClient["2001:db8:1::2"])
	}
	tail := strings.Join(got[len(got)-2:], " ")
	if tail != "192.0.2.1:4000 [2001:db8:2::1]:4001" {
		t.Errorf("IPv4 and another prefix were not served after one /64 took its share: %s", tail)
	}
}

// A LAN that holds the whole total does not keep out the router itself: an operator who comes in
// through an SSH tunnel arrives from loopback. Loopback has one share of its own, outside the total.
func TestLimitConnsKeepsLoopbackOpenWhenTheTotalIsTaken(t *testing.T) {
	l := &connLimiter{perClient: map[string]int{}, maxPerClient: 2, maxTotal: 2}
	got := served(l, "192.0.2.1:1", "192.0.2.2:2", // the total is taken
		"192.0.2.3:3", // refused
		"127.0.0.1:4", // served
		"[::1]:5",     // served: the same share
		"127.0.0.2:6", // refused: the loopback share is full
		"192.0.2.4:7") // still refused
	if want := "192.0.2.1:1 192.0.2.2:2 127.0.0.1:4 [::1]:5"; strings.Join(got, " ") != want {
		t.Fatalf("served %v, want %s", got, want)
	}
	if l.total != 2 || l.perClient[connLoopback] != 2 {
		t.Fatalf("total %d (loopback must not count), loopback share %d", l.total, l.perClient[connLoopback])
	}
}

// One device with many addresses takes the whole total; a client that holds nothing still gets in, at
// the cost of the one that holds the most, and the holder cannot take the place back.
func TestLimitConnsMakesRoomForAClientThatHoldsNothing(t *testing.T) {
	var peers []string
	for i := range 8 {
		for range 64 {
			peers = append(peers, net.JoinHostPort(net.IPv4(192, 0, 2, byte(10+i)).String(), "40000"))
		}
	}
	l := LimitConns(nil).(*connLimiter)
	if got := served(l, peers...); len(got) != 512 {
		t.Fatalf("%d connections before the owner", len(got))
	}
	owner := "192.0.2.99:50000"
	if got := served(l, owner, owner, owner); len(got) != 3 {
		t.Fatalf("the owner got %d of 3 connections", len(got))
	}
	if l.total != 512 {
		t.Fatalf("total = %d", l.total)
	}
	if got := served(l, slices.Repeat([]string{"192.0.2.10:40000"}, 5)...); len(got) != 0 {
		t.Fatalf("the holder took %d places back", len(got))
	}
}

// One device with a few IPv6 addresses held its whole /64's share, and everyone else on the LAN was
// refused over IPv6. A client that holds nothing takes a place from the one that holds the most, as it
// does in the total, and only from within its own /64.
func TestLimitConnsMakesRoomInsideAnIPv6Prefix(t *testing.T) {
	var peers []string
	for a := range 4 {
		for range maxConnsPerClient {
			peers = append(peers, "[2001:db8:1::"+strconv.Itoa(a+1)+"]:40000")
		}
	}
	for range maxConnsPerClient {
		peers = append(peers, "192.0.2.1:40000")
	}
	l := LimitConns(nil).(*connLimiter)
	if got := served(l, peers...); len(got) != len(peers) {
		t.Fatalf("%d of %d connections before the owner", len(got), len(peers))
	}
	owner := "[2001:db8:1::99]:50000"
	if got := served(l, owner, owner, owner); len(got) != 3 {
		t.Fatalf("the owner got %d of 3 connections", len(got))
	}
	if n := l.perPrefix["2001:db8:1::/64"]; n != maxConnsTotal/2 {
		t.Fatalf("the /64 holds %d, want %d", n, maxConnsTotal/2)
	}
	if n := l.perClient["192.0.2.1"]; n != maxConnsPerClient {
		t.Fatalf("a place was taken from outside the /64: IPv4 client holds %d", n)
	}
	if got := served(l, "[2001:db8:1::1]:40001"); len(got) != 0 {
		t.Fatal("the holder took the place back")
	}
}
