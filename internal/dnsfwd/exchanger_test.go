package dnsfwd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type echoDNSServer struct {
	tcp       net.Listener
	udp       net.PacketConn
	accepts   atomic.Int32
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func newEchoDNSServer(t *testing.T) *echoDNSServer {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		tcp.Close()
		t.Fatal(err)
	}
	e := &echoDNSServer{tcp: tcp, udp: udp}
	e.wg.Add(2)
	go e.serveTCP()
	go e.serveUDP()
	t.Cleanup(func() {
		e.closeOnce.Do(func() {
			_ = e.tcp.Close()
			_ = e.udp.Close()
		})
		e.wg.Wait()
	})
	return e
}

func (e *echoDNSServer) serveUDP() {
	defer e.wg.Done()
	buf := make([]byte, maxDNSBody)
	for {
		n, addr, err := e.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		info, err := parseQuery(query)
		if err != nil {
			continue
		}
		var msg []byte
		if wireNameString(info.qname) == "truncate.example.com." {
			msg = testResponse(query, 0, nil, nil)
			msg[2] |= 0x02
		} else {
			msg = respondOK(query)
		}
		_, _ = e.udp.WriteTo(msg, addr)
	}
}

func (e *echoDNSServer) serveTCP() {
	defer e.wg.Done()
	for {
		conn, err := e.tcp.Accept()
		if err != nil {
			return
		}
		e.accepts.Add(1)
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			defer conn.Close()
			for {
				var header [2]byte
				if _, err := io.ReadFull(conn, header[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(header[:]))
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				msg := respondOK(query)
				binary.BigEndian.PutUint16(header[:], uint16(len(msg)))
				if _, err := conn.Write(header[:]); err != nil {
					return
				}
				if _, err := conn.Write(msg); err != nil {
					return
				}
			}
		}()
	}
}

func TestUDPAndTCPExchangers(t *testing.T) {
	echo := newEchoDNSServer(t)
	addr := echo.tcp.Addr().String()
	udp := &udpExchanger{addr: addr}
	msg, err := udp.Exchange(context.Background(), testQuery(1, "example.com", 1, 1))
	if err != nil || msg[2]&0x80 == 0 {
		t.Fatalf("UDP exchange: %x, %v", msg, err)
	}
	msg, err = udp.Exchange(context.Background(), testQuery(2, "truncate.example.com", 1, 1))
	if err != nil {
		t.Fatal(err)
	}
	if msg[2]&0x02 != 0 || binary.BigEndian.Uint16(msg[6:8]) != 1 {
		t.Fatal("UDP truncation did not retry over TCP")
	}
	if echo.accepts.Load() != 1 {
		t.Fatalf("TCP retry connections = %d", echo.accepts.Load())
	}

	tcp := &tcpExchanger{addr: addr}
	for i := 0; i < 2; i++ {
		if _, err := tcp.Exchange(context.Background(), testQuery(uint16(i+3), "example.com", 1, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if echo.accepts.Load() != 3 {
		t.Fatalf("TCP exchanges reused connections: accepts=%d", echo.accepts.Load())
	}
}

func TestTLSExchangerReuseAndReconnect(t *testing.T) {
	certificate, pool := testCertificate(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	var accepts atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			number := accepts.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				exchanges := 1
				if number == 1 {
					exchanges = 2
				}
				for i := 0; i < exchanges; i++ {
					var header [2]byte
					if _, err := io.ReadFull(conn, header[:]); err != nil {
						return
					}
					query := make([]byte, binary.BigEndian.Uint16(header[:]))
					if _, err := io.ReadFull(conn, query); err != nil {
						return
					}
					msg := respondOK(query)
					binary.BigEndian.PutUint16(header[:], uint16(len(msg)))
					if _, err := conn.Write(header[:]); err != nil {
						return
					}
					if _, err := conn.Write(msg); err != nil {
						return
					}
				}
			}()
		}
	}()
	oldRoots := testRootCAs
	testRootCAs = pool
	created, err := newExchanger(Upstream{Type: "tls", Addr: listener.Addr().String(), SNI: "localhost"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ex := created.(*tlsExchanger)
	for i := 0; i < 3; i++ {
		msg, err := ex.Exchange(context.Background(), testQuery(uint16(i+1), "example.com", 1, 1))
		if err != nil {
			t.Fatalf("DoT exchange %d: %v", i, err)
		}
		if !validResponse(mustQueryInfo(t, testQuery(uint16(i+1), "example.com", 1, 1)), msg) {
			t.Fatal("invalid DoT response")
		}
	}
	if err := ex.Close(); err != nil {
		t.Fatal(err)
	}
	testRootCAs = oldRoots
	_ = listener.Close()
	wg.Wait()
	if accepts.Load() != 2 {
		t.Fatalf("DoT connections = %d, want one reused and one reconnect", accepts.Load())
	}
}

func TestHTTPSExchanger(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" {
			t.Errorf("unexpected DoH request: %s %s %s", r.Method, r.URL.Path, r.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if body[0] != 0 || body[1] != 0 {
			t.Errorf("DoH upstream ID = %d, want 0", binary.BigEndian.Uint16(body[:2]))
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(testResponse(body, 0, []testRR{testA("example.com", 60)}, nil))
	}))
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	oldRoots := testRootCAs
	testRootCAs = pool
	exchanger, err := newExchanger(Upstream{
		Type: "https",
		Addr: strings.TrimPrefix(server.URL, "https://"),
		SNI:  "example.com", // httptest certificates name example.com
		Path: "/dns-query",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := exchanger.Exchange(context.Background(), testQuery(0x7777, "example.com", 1, 1))
	if err != nil {
		t.Fatal(err)
	}
	if msg[3]&0x0f != 0 || requests.Load() != 1 {
		t.Fatalf("DoH response = %x, requests=%d", msg[:4], requests.Load())
	}
	https := exchanger.(*httpsExchanger)
	if !https.transport.ForceAttemptHTTP2 || https.transport.MaxIdleConns != 4 || https.transport.IdleConnTimeout != 90*time.Second {
		t.Fatal("DoH transport limits are not configured")
	}
	if https.transport.TLSHandshakeTimeout != httpsDialTimeout || https.transport.HTTP2 == nil || https.transport.HTTP2.PingTimeout == 0 {
		t.Fatal("an attempt to open a DoH connection has no bound of its own")
	}
	https.CloseIdleConnections()
	if _, err := exchanger.Exchange(context.Background(), testQuery(0x7778, "example.com", 1, 1)); err != nil {
		t.Fatalf("after the idle connections were dropped: %v", err)
	}
	if err := exchanger.Close(); err != nil {
		t.Fatal(err)
	}
	testRootCAs = oldRoots
	server.Close()
}

func TestHTTPSRejectsBadResponses(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"status", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/dns-message")
			w.WriteHeader(http.StatusBadGateway)
		}},
		{"content type", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(make([]byte, dnsHeaderLen))
		}},
		{"body limit", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(make([]byte, maxDNSBody+1))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(test.handler)
			pool := x509.NewCertPool()
			pool.AddCert(server.Certificate())
			oldRoots := testRootCAs
			testRootCAs = pool
			exchanger, err := newExchanger(Upstream{Type: "https", Addr: strings.TrimPrefix(server.URL, "https://"), SNI: "example.com", Path: "/dns-query"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			msg, err := exchanger.Exchange(context.Background(), testQuery(1, "example.com", 1, 1))
			if err == nil || msg != nil {
				t.Fatalf("bad DoH response accepted: %d bytes, %v", len(msg), err)
			}
			_ = exchanger.Close()
			testRootCAs = oldRoots
			server.Close()
		})
	}
}

func TestConfigDefaultsAndValidation(t *testing.T) {
	cfg, err := prepareConfig(Config{Upstreams: []Upstream{
		{Type: "udp", Addr: "127.0.0.1"},
		{Type: "tcp", Addr: "127.0.0.1"},
		{Type: "tls", Addr: "dns.example"},
		{Type: "https", Addr: "dns.example"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Timeout != 2*time.Second || cfg.CacheEntries != 2048 || cfg.MaxInflight != 128 || cfg.MaxTTL != 86400 {
		t.Fatalf("defaults = %+v", cfg)
	}
	wantPorts := []string{"53", "53", "853", "443"}
	for i, want := range wantPorts {
		_, port, err := net.SplitHostPort(cfg.Upstreams[i].Addr)
		if err != nil || port != want {
			t.Fatalf("upstream %d address = %q, want port %s", i, cfg.Upstreams[i].Addr, want)
		}
	}
	if cfg.Upstreams[2].SNI != "dns.example" || cfg.Upstreams[3].Path != "/dns-query" {
		t.Fatalf("TLS defaults = %+v", cfg.Upstreams[2:])
	}

	invalid := []Config{
		{},
		{Upstreams: []Upstream{{Type: "bad", Addr: "127.0.0.1"}}},
		{Upstreams: []Upstream{{Type: "tls", Addr: "127.0.0.1"}}},
		{Upstreams: []Upstream{{Type: "udp", Addr: "127.0.0.1", Iface: "eth0"}}},
		{Upstreams: []Upstream{{Type: "https", Addr: "dns.example", Path: "dns-query"}}},
		{Upstreams: []Upstream{{Type: "udp", Addr: "127.0.0.1"}}, MinTTL: 10, MaxTTL: 9},
		{Upstreams: []Upstream{{Type: "udp", Addr: "127.0.0.1"}}, Timeout: -time.Second},
	}
	for i, config := range invalid {
		if _, err := New(config); err == nil {
			t.Errorf("invalid config %d was accepted", i)
		}
	}
}

func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func TestNetworkExchangeTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	ex := &tcpExchanger{addr: listener.Addr().String()}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = ex.Exchange(ctx, testQuery(1, "example.com", 1, 1))
	if err == nil {
		t.Fatal("blocked exchange did not time out")
	}
	conn := <-accepted
	_ = conn.Close()
	if !strings.Contains(fmt.Sprint(err), "timeout") && !errorsIsDeadline(err) {
		t.Fatalf("timeout error = %v", err)
	}
}

func errorsIsDeadline(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)
}

// A datagram with another transaction ID is not this query's answer: the exchanger waits for the
// right one instead of returning a late or forged reply.
func TestUDPExchangerSkipsForeignID(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		forged := testResponse(query, 0, []testRR{testA("example.com", 60)}, nil)
		forged[0], forged[1] = query[0]^0xff, query[1]
		_, _ = pc.WriteTo(forged, from)
		_, _ = pc.WriteTo(testResponse(query, 0, []testRR{testA("example.com", 30)}, nil), from)
	}()
	udp := &udpExchanger{addr: pc.LocalAddr().String()}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	msg, err := udp.Exchange(ctx, testQuery(9, "example.com", 1, 1))
	if err != nil {
		t.Fatal(err)
	}
	if ttl := binary.BigEndian.Uint32(msg[len(msg)-10 : len(msg)-6]); ttl != 30 {
		t.Fatalf("took the forged reply: ttl %d", ttl)
	}
}

// A resolver's path can be the account's profile, and the error of a failed exchange is kept in the
// counters the panel shows.
func TestHTTPSErrorNamesNoPath(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // nothing listens there now
	ex, err := NewExchanger(Upstream{Type: "https", Addr: addr, Path: "/profile-topsecret"})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = ex.Exchange(ctx, make([]byte, 12))
	if err == nil {
		t.Fatal("an exchange with nobody succeeded")
	}
	var op *net.OpError
	if strings.Contains(err.Error(), "topsecret") || !errors.As(err, &op) {
		t.Errorf("error = %v, want the dial error without the path", err)
	}
}
