package dnsfwd

import (
	"context"
	"testing"
	"time"
)

// A handler that panics costs that one query an error, not the process.
func TestResolveRecoversFromAPanic(t *testing.T) {
	s, err := New(Config{
		Upstreams: []Upstream{{Tag: "u", Type: "udp", Addr: "127.0.0.1:9"}},
		Handler:   func(context.Context, []byte) ([]byte, bool) { panic("boom") },
	})
	if err != nil {
		t.Fatal(err)
	}
	q := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	if reply, err := s.Resolve(context.Background(), q); err == nil || reply != nil {
		t.Fatalf("a panicking handler answered %v, %v", reply, err)
	}
}

// A panic in the exchange ends the flight like any other end. Left registered, the name was never
// asked again: the query that waited on the flight waited for good, and so did every later one.
func TestAPanicInTheExchangeDoesNotWedgeTheName(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	ex := &fakeExchanger{handler: func(_ context.Context, query []byte, index int) ([]byte, error) {
		if index == 0 {
			close(started)
			<-release
			panic("boom in the exchanger")
		}
		return respondOK(query), nil
	}}
	s := newCoreServer(t, Config{}, ex)
	q := testQuery(0x1234, "example.com", 1, 1)
	waiter := make(chan error, 1)
	go func() {
		<-started // the leader's exchange is under way: this query waits on its flight
		go func() {
			time.Sleep(50 * time.Millisecond) // let the waiter reach the flight first
			close(release)
		}()
		_, err := s.Resolve(context.Background(), q)
		waiter <- err
	}()
	if reply, err := s.Resolve(context.Background(), q); err == nil || reply != nil {
		t.Fatalf("the query whose exchange panicked answered %v, %v", reply, err)
	}
	select {
	case <-waiter: // an error or, had it arrived after the flight ended, an answer: either way it returned
	case <-time.After(5 * time.Second):
		t.Fatal("a query waiting on the lost flight never returned")
	}
	s.mu.Lock()
	left := len(s.flights)
	s.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d flights left registered after the panic", left)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if reply, err := s.Resolve(ctx, q); err != nil || reply == nil {
		t.Fatalf("the name is not asked again after the panic: %v, %v", reply, err)
	}
}
