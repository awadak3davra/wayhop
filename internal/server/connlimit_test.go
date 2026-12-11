package server

import (
	"io"
	"net"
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

// One client cannot hold more than its share of the panel's connections: the one over the bound is
// closed as it arrives, and a slot comes back when a connection closes.
func TestLimitConnsBoundsOneClient(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &connLimiter{Listener: inner, perClient: map[string]int{}, maxPerClient: 3, maxTotal: 100}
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
	total, mine := l.total, l.perClient["127.0.0.1"]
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
	l := &connLimiter{Listener: inner, perClient: map[string]int{}, maxPerClient: 100, maxTotal: 2}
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
