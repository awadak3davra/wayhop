package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wayhop/internal/dnscheck"
	"wayhop/internal/platform"
)

type dnsServerTestNet struct {
	dnsCheckFakeNet
	to, iface string
	rcode     byte
	err       error
	silent    bool
}

func (n *dnsServerTestNet) UDP(_ context.Context, p dnscheck.Path, server string, q []byte, _ time.Duration) ([]dnscheck.Reply, error) {
	n.to, n.iface = server, p.Iface
	if n.silent || n.err != nil {
		return nil, n.err
	}
	msg := append([]byte(nil), q...)
	msg[2], msg[3] = 0x81, 0x80|n.rcode
	return []dnscheck.Reply{{From: server, Msg: msg}}, nil
}

// A resolver with one wrong digit was saved without a word and found when the home had no names.
func TestDNSServerTest(t *testing.T) {
	s, _ := newDNSCheckTestServer(t)
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.dnsCheckWANOf = func() (string, error) { return "wan0", nil }
	n := &dnsServerTestNet{}
	s.dnsCheckNetOf = func() dnscheck.Net { return n }
	ask := func(body string) string {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleDNSServerTest(w, httptest.NewRequest(http.MethodPost, "/api/dns/server/test", strings.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d (%s)", body, w.Code, w.Body.String())
		}
		return strings.TrimSpace(w.Body.String())
	}
	want := func(body, result, to, iface string) {
		t.Helper()
		n.to, n.iface = "", ""
		if got := ask(body); got != `{"result":"`+result+`"}` || n.to != to || n.iface != iface {
			t.Errorf("%s: %s asked %q from %q, want %s, %q from %q", body, got, n.to, n.iface, result, to, iface)
		}
	}
	want(`{"type":"udp","server":"203.0.113.53"}`, "ok", "203.0.113.53", "wan0")
	want(`{"type":"udp","server":"203.0.113.53","server_port":5353}`, "ok", "203.0.113.53:5353", "wan0")
	want(`{"type":"udp","server":" [2001:db8::53] "}`, "ok", "2001:db8::53", "wan0") // as it would be saved
	// One at home is not behind the provider's interface.
	want(`{"type":"udp","server":"10.77.0.5"}`, "ok", "10.77.0.5", "")
	// Ways this router cannot ask from say nothing about the resolver.
	want(`{"type":"udp","server":"203.0.113.53","detour":"some-proxy"}`, "unknown", "", "")
	want(`{"type":"quic","server":"203.0.113.53"}`, "unknown", "", "")
	want(`{"type":"fakeip"}`, "unknown", "", "")
	n.rcode = 3
	want(`{"type":"udp","server":"203.0.113.53"}`, "ok", "203.0.113.53", "wan0")
	n.rcode = 5
	want(`{"type":"udp","server":"203.0.113.53"}`, "silent", "203.0.113.53", "wan0")
	n.rcode, n.silent = 0, true
	want(`{"type":"udp","server":"203.0.113.53"}`, "silent", "203.0.113.53", "wan0")
	// The resolver's own name: absent is an answer, a router without names right now is not.
	n.err = &net.DNSError{Err: "no such host", Name: "dns.example.com", IsNotFound: true}
	want(`{"type":"udp","server":"dns.example.com"}`, "silent", "dns.example.com", "wan0")
	n.err = &net.DNSError{Err: "server misbehaving", Name: "dns.example.com"}
	want(`{"type":"udp","server":"dns.example.com"}`, "unknown", "dns.example.com", "wan0")
	n.err = errors.New("network is unreachable")
	want(`{"type":"udp","server":"203.0.113.53"}`, "silent", "203.0.113.53", "wan0")
}
