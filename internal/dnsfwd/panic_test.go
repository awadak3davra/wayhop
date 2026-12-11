package dnsfwd

import (
	"context"
	"testing"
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
