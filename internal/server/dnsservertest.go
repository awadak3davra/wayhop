package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"wayhop/internal/dnscheck"
	"wayhop/internal/model"
)

// One question to a resolver that is about to be saved. Only the shape of its address was checked, so
// one wrong digit, or a server the provider does not let through, was found when the home had no names.

const (
	dnsServerSilent  = "silent"  // nothing usable came back
	dnsServerOK      = "ok"      // it answered
	dnsServerUnknown = "unknown" // this router cannot ask it from here: says nothing about the resolver

	dnsServerTestName = "example.com"
	dnsServerTestTime = 5 * time.Second
)

// handleDNSServerTest (POST /api/dns/server/test, a resolver as PUT /api/dns takes it) asks the resolver
// one name, the way the resolver would be asked: from the provider's interface, or through its detour
// where that is a tunnel of the router. Nothing is saved.
func (s *Server) handleDNSServerTest(w http.ResponseWriter, r *http.Request) {
	var srv model.DNSServer
	if err := decodeJSONBody(r.Body, &srv); err != nil {
		writeErrNoStore(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	srv.Server, srv.SNI = model.DNSServerAddr(srv.Server), model.DNSServerAddr(srv.SNI) // as it would be saved
	result := dnsServerUnknown
	if s.dnsServerTestMu.TryLock() { // one at a time: it holds a socket for up to five seconds
		defer s.dnsServerTestMu.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), dnsServerTestTime)
		defer cancel()
		result = s.askDNSServer(ctx, srv)
	}
	writeJSONNoStore(w, http.StatusOK, map[string]any{"result": result})
}

// dnsServerPath is where a question to srv leaves the router; false when that is not a way a probe can
// take (a proxy outbound, a tunnel that is not up).
func (s *Server) dnsServerPath(srv model.DNSServer) (dnscheck.Path, bool) {
	via := srv.Detour
	if via == "" {
		via = model.OutboundDirect
		// A resolver inside the home is not behind the provider's interface.
		if a, err := netip.ParseAddr(srv.Server); err == nil && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()) {
			return dnscheck.Path{Kind: dnscheck.PathWAN}, true
		}
	}
	prof := s.store.Profile()
	v, ok := dnsFastVia(s.dnsFastVias(&prof), via)
	return dnscheck.Path{Iface: v.Iface, Kind: v.Kind, Label: v.Label}, ok
}

func (s *Server) askDNSServer(ctx context.Context, srv model.DNSServer) string {
	path, ok := s.dnsServerPath(srv)
	q := dnsCheckQuery(dnsServerTestName)
	if !ok || srv.Server == "" || q == nil || srv.ServerPort < 0 || srv.ServerPort > 65535 {
		return dnsServerUnknown
	}
	host := srv.SNI
	if host == "" {
		host = srv.Server
	}
	entry := dnscheck.FastEntry{IP: srv.Server, Host: host, DoHPath: srv.Path}
	if entry.DoHPath == "" {
		entry.DoHPath = "/dns-query"
	}
	var err error
	var msg []byte
	switch srv.Type {
	case "udp":
		n := s.dnsCheckNet()
		if n == nil {
			return dnsServerUnknown
		}
		to := srv.Server
		if srv.ServerPort != 0 {
			to = net.JoinHostPort(to, strconv.Itoa(srv.ServerPort))
		}
		// A datagram may be lost: two tries before the resolver is called silent.
		for try := 0; try < 2 && len(msg) == 0 && err == nil; try++ {
			var replies []dnscheck.Reply
			if replies, err = n.UDP(ctx, path, to, q, 2*time.Second); len(replies) > 0 {
				msg, err = replies[0].Msg, nil
			}
		}
	case "tls", "https":
		n := s.dnsFastNet()
		if n == nil {
			return dnsServerUnknown
		}
		if c, ok := n.(*dnscheck.FastNetClient); ok && srv.ServerPort != 0 {
			own := *c
			own.Port = srv.ServerPort
			n = &own
		}
		open := n.DoT
		if srv.Type == "https" {
			open = n.DoH
		}
		var conn dnscheck.FastConn
		if conn, err = open(ctx, path, entry); err == nil {
			msg, err = conn.Query(ctx, q)
			_ = conn.Close()
		}
	default: // tcp, quic, h3 and the ones that are not a server
		return dnsServerUnknown
	}
	// The name of the resolver could not be looked up here. That it does not exist is an answer; a router
	// without names right now is not.
	var lookup *net.DNSError
	if errors.As(err, &lookup) && !lookup.IsNotFound {
		return dnsServerUnknown
	}
	if err != nil || len(msg) < 12 || msg[0] != q[0] || msg[1] != q[1] {
		return dnsServerSilent
	}
	// "No such name" is an answer too: a company's resolver may know only its own names. One that refuses
	// or fails is no resolver for the home.
	if rcode := msg[3] & 15; rcode != 0 && rcode != 3 {
		return dnsServerSilent
	}
	return dnsServerOK
}
