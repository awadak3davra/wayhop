package dnsfwd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sync"
	"syscall"
	"time"
)

// testRootCAs is nil in production; loopback tests install a private root pool.
var testRootCAs *x509.CertPool

type socketControl func(network, address string, c syscall.RawConn) error

type udpExchanger struct {
	addr    string
	control socketControl
}

type tcpExchanger struct {
	addr    string
	control socketControl
}

// errNotAttempted marks a query that never reached the upstream (no free connection in time), so it
// says nothing about the upstream's health.
var errNotAttempted = errors.New("dnsfwd: no free upstream connection in time")

// dotConns is how many DoT connections one upstream keeps: queries are not pipelined, so a burst
// would otherwise queue behind one connection and time out.
const dotConns = 4

type tlsExchanger struct {
	addr    string
	control socketControl
	config  *tls.Config
	sem     chan struct{} // one token per connection; a query waits for one, bounded by its context
	mu      sync.Mutex
	closed  bool
	idle    []*dotSlot // free connections, the most recently used last so a quiet upstream keeps one
}

type dotSlot struct{ conn net.Conn }

type httpsExchanger struct {
	url       string
	client    *http.Client
	transport *http.Transport
}

// httpsDialTimeout bounds each half of opening a connection to an HTTPS upstream: TCP, then TLS.
const httpsDialTimeout = 5 * time.Second

// CloseIdleConnections drops the connections kept open for the next question.
func (e *httpsExchanger) CloseIdleConnections() { e.transport.CloseIdleConnections() }

// NewExchanger returns the exchanger for one upstream, unbound to any interface, for a caller that asks
// single questions without a Server. A "https" upstream needs its Path set.
func NewExchanger(up Upstream) (Exchanger, error) { return newExchanger(up, nil) }

func newExchanger(up Upstream, control func(string) func(string, string, syscall.RawConn) error) (Exchanger, error) {
	var bind socketControl
	if up.Iface != "" && control != nil {
		bind = control(up.Iface)
	}
	switch up.Type {
	case "udp":
		return &udpExchanger{addr: up.Addr, control: bind}, nil
	case "tcp":
		return &tcpExchanger{addr: up.Addr, control: bind}, nil
	case "tls":
		e := &tlsExchanger{
			addr:    up.Addr,
			control: bind,
			config:  &tls.Config{ServerName: up.SNI, RootCAs: testRootCAs},
			sem:     make(chan struct{}, dotConns),
		}
		for i := 0; i < dotConns; i++ {
			e.idle = append(e.idle, &dotSlot{})
		}
		return e, nil
	case "https":
		// net/http finishes a dial after the request that asked for it has gone, so a dial has to end by
		// itself: with the provider down, each lookup would otherwise leave sockets behind for minutes.
		// The pings find a connection that died with the link.
		dialer := &net.Dialer{Timeout: httpsDialTimeout}
		dialer.Control = bind
		transport := &http.Transport{
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: httpsDialTimeout,
			HTTP2:               &http.HTTP2Config{SendPingTimeout: 15 * time.Second, PingTimeout: 5 * time.Second},
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        4,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     90 * time.Second,
			TLSClientConfig:     &tls.Config{ServerName: up.SNI, RootCAs: testRootCAs},
		}
		u := (&url.URL{Scheme: "https", Host: up.Addr, Path: up.Path}).String()
		return &httpsExchanger{url: u, client: &http.Client{Transport: transport}, transport: transport}, nil
	default:
		return nil, fmt.Errorf("unsupported upstream type %q", up.Type)
	}
}

func (e *udpExchanger) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	wire, err := randomQueryID(query)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Control: e.control}
	conn, err := dialer.DialContext(ctx, "udp", e.addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := interruptOnCancel(ctx, conn)
	defer stop()
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	buf := make([]byte, maxDNSBody)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		// A connected UDP socket accepts datagrams only from the resolved Addr peer; a datagram with
		// another ID is not the answer to this query (a late or forged one) and is skipped.
		msg := buf[:n]
		if !sameID(msg, wire) {
			continue
		}
		if msg[2]&0x02 != 0 {
			return exchangeTCPWire(ctx, e.addr, e.control, wire)
		}
		return append([]byte(nil), msg...), nil
	}
}

// sameID reports whether a reply carries the query's transaction ID.
func sameID(reply, query []byte) bool {
	return len(reply) >= dnsHeaderLen && len(query) >= 2 && reply[0] == query[0] && reply[1] == query[1]
}

func (e *udpExchanger) Close() error { return nil }

func (e *tcpExchanger) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	wire, err := randomQueryID(query)
	if err != nil {
		return nil, err
	}
	return exchangeTCPWire(ctx, e.addr, e.control, wire)
}

func (e *tcpExchanger) Close() error { return nil }

func exchangeTCPWire(ctx context.Context, addr string, control socketControl, query []byte) ([]byte, error) {
	if len(query) > 65535 {
		return nil, errors.New("dnsfwd: query too large for TCP framing")
	}
	dialer := net.Dialer{Control: control}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := interruptOnCancel(ctx, conn)
	defer stop()
	msg, err := tcpRoundTrip(conn, query)
	if err == nil && !sameID(msg, query) {
		return nil, errors.New("dnsfwd: TCP reply with another transaction ID")
	}
	return msg, err
}

func tcpRoundTrip(conn net.Conn, query []byte) ([]byte, error) {
	if len(query) > 65535 {
		return nil, errors.New("dnsfwd: query too large for TCP framing")
	}
	var frame [2]byte
	binary.BigEndian.PutUint16(frame[:], uint16(len(query)))
	if _, err := conn.Write(frame[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, frame[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(frame[:]))
	if size < dnsHeaderLen {
		return nil, errors.New("dnsfwd: short TCP DNS response")
	}
	msg := make([]byte, size)
	if _, err := io.ReadFull(conn, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func (e *tlsExchanger) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	wire, err := randomQueryID(query)
	if err != nil {
		return nil, err
	}
	select {
	case e.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, errNotAttempted
	}
	defer func() { <-e.sem }()
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, net.ErrClosed
	}
	slot := e.idle[len(e.idle)-1]
	e.idle = e.idle[:len(e.idle)-1]
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		if e.closed && slot.conn != nil {
			_ = slot.conn.Close()
			slot.conn = nil
		}
		e.idle = append(e.idle, slot)
		e.mu.Unlock()
	}()
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if slot.conn == nil {
			dialer := &net.Dialer{Control: e.control}
			tlsDialer := tls.Dialer{NetDialer: dialer, Config: e.config}
			slot.conn, err = tlsDialer.DialContext(ctx, "tcp", e.addr)
			if err != nil {
				lastErr = err
				slot.conn = nil
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				continue
			}
		}
		stop := interruptOnCancel(ctx, slot.conn)
		msg, err := tcpRoundTrip(slot.conn, wire)
		stop()
		if err == nil && !sameID(msg, wire) {
			// No pipelining, so the reply must be this query's: anything else desynchronised the stream.
			err = errors.New("dnsfwd: DoT reply with another transaction ID")
		}
		if err == nil {
			return msg, nil
		}
		lastErr = err
		_ = slot.conn.Close()
		slot.conn = nil
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

// Close marks the exchanger closed and closes the idle connections; one in use is closed by its query
// when it gives it back.
func (e *tlsExchanger) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	var errs []error
	for _, slot := range e.idle {
		if slot.conn != nil {
			if err := slot.conn.Close(); err != nil {
				errs = append(errs, err)
			}
			slot.conn = nil
		}
	}
	return errors.Join(errs...)
}

func (e *httpsExchanger) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	wire := append([]byte(nil), query...)
	if len(wire) < 2 {
		return nil, errors.New("dnsfwd: query shorter than transaction ID")
	}
	wire[0], wire[1] = 0, 0
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	resp, err := e.client.Do(req)
	if err != nil {
		// *url.Error repeats the address, and a resolver's path can be the account's profile. The text
		// ends in the DNS page's counters, whose own list of resolvers has the path masked.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dnsfwd: DoH status %s", resp.Status)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/dns-message" {
		return nil, errors.New("dnsfwd: invalid DoH content type")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDNSBody {
		return nil, errors.New("dnsfwd: DoH response exceeds 64 KiB")
	}
	return body, nil
}

func (e *httpsExchanger) Close() error {
	e.transport.CloseIdleConnections()
	return nil
}

func randomQueryID(query []byte) ([]byte, error) {
	if len(query) < 2 {
		return nil, errors.New("dnsfwd: query shorter than transaction ID")
	}
	wire := append([]byte(nil), query...)
	if _, err := rand.Read(wire[:2]); err != nil {
		return nil, fmt.Errorf("dnsfwd: random DNS ID: %w", err)
	}
	return wire, nil
}

// interruptOnCancel applies context deadlines and interrupts an active read on cancellation.
func interruptOnCancel(ctx context.Context, conn net.Conn) func() {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	return func() {
		stop()
		_ = conn.SetDeadline(time.Time{})
	}
}
