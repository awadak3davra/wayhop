package server

import (
	"fmt"
	"net/netip"
	"os"
	"testing"
)

// The kernel itself says who put a route there; loopback's is its own (RTPROT_KERNEL) on every host.
func TestReadFIBRouteAsksTheKernel(t *testing.T) {
	if a := os.Getenv("WAYHOP_FIB_ADDR"); a != "" { // TestOpenWrtWANNetns asks from inside its namespace
		r, err := readFIBRoute(netip.MustParseAddr(a))
		fmt.Printf("fib-answer %d %s %v\n", r.Proto, r.Dev, err)
		return
	}
	r, err := readFIBRoute(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Dev == "" || r.Proto != 2 {
		t.Errorf("127.0.0.1 = %+v, want the kernel's own route and its device", r)
	}
	if _, err := readFIBRoute(netip.MustParseAddr("::1")); err == nil {
		t.Error("an IPv6 address was asked as an IPv4 one")
	}
}
