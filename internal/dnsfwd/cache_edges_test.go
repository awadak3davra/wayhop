package dnsfwd

import (
	"context"
	"sync/atomic"
	"syscall"
	"testing"
)

func TestCacheTTLClampsAndSOAMinimum(t *testing.T) {
	query := testQuery(1, "example.com", 1, 1)
	plain := testResponse(query, 0, []testRR{testA("example.com", 100)}, []testRR{testA("example.com", 50)})
	ttl, _, ok := cacheTTL(plain, 10, 40)
	if !ok || ttl != 40 {
		t.Fatalf("MaxTTL clamp = %d, %v", ttl, ok)
	}
	short := testResponse(query, 0, []testRR{testA("example.com", 5)}, nil)
	ttl, _, ok = cacheTTL(short, 10, 40)
	if !ok || ttl != 10 {
		t.Fatalf("MinTTL clamp = %d, %v", ttl, ok)
	}
	nx := testResponse(query, 3, nil, []testRR{testSOA("example.com", 90, 30)})
	ttl, _, ok = cacheTTL(nx, 0, 86400)
	if !ok || ttl != 30 {
		t.Fatalf("SOA minimum TTL = %d, %v", ttl, ok)
	}
	for _, msg := range [][]byte{
		testResponse(query, 0, nil, nil),
		testResponse(query, 3, nil, nil),
		testResponse(query, 4, []testRR{testA("example.com", 60)}, nil),
	} {
		if _, _, ok := cacheTTL(msg, 0, 86400); ok {
			t.Fatal("uncacheable response was accepted")
		}
	}
}

func TestControlBindingCallback(t *testing.T) {
	echo := newEchoDNSServer(t)
	var calls atomic.Int32
	control := func(iface string) func(string, string, syscall.RawConn) error {
		if iface != "test0" {
			t.Errorf("interface = %q", iface)
		}
		return func(_, _ string, conn syscall.RawConn) error {
			calls.Add(1)
			return conn.Control(func(uintptr) {})
		}
	}
	cfg := Config{
		Upstreams: []Upstream{{Type: "udp", Addr: echo.tcp.Addr().String(), Iface: "test0"}},
		Control:   control,
	}
	server, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := server.Resolve(context.Background(), testQuery(1, "example.com", 1, 1))
	if err != nil {
		t.Fatal(err)
	}
	if msg[3]&0x0f != 0 || calls.Load() == 0 {
		t.Fatal("upstream socket was not bound through Control")
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
}
