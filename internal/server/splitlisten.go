package server

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// splitlisten.go serves plain HTTP and HTTPS on one port. The panel keeps the address the operator
// knows (http://<router>:8088), and the same port answers TLS once a certificate is in service, so
// the panel can move a browser to https without a second port, a firewall rule or a changed bookmark.
//
// Every accepted connection is looked at once: its first byte is read with a deadline. 0x16 opens a
// TLS handshake record, and the connection goes to the HTTPS server wrapped in tls.Server, so net/http
// performs the handshake and fills r.TLS as on any TLS listener. Anything else goes to the plain server
// with that byte put back. Go's own answer to plain HTTP on a TLS port is a fixed 400 that cannot be
// turned into anything useful, which is why the split happens before either server sees the socket.
//
// The look happens in a goroutine per connection, so a client that connects and sends nothing holds
// only its own goroutine, for at most splitPeekTimeout; the connection limiter in front counts it like
// any other connection. Connections still being looked at when the listeners close are closed too.

// splitPeekTimeout bounds the wait for a connection's first byte: the same bound net/http puts on a
// request's headers (ReadHeaderTimeout), since a browser opens connections ahead of need and keeps an
// idle one for about that long. A variable so a test can shorten it.
var splitPeekTimeout = 10 * time.Second

// tlsRecordHandshake is the first byte of every TLS ClientHello (record type 22).
const tlsRecordHandshake = 0x16

// SplitTLS divides ln into a plain listener and a TLS listener. tlsConf supplies the certificate;
// its GetCertificate may fail while none is in service, and the handshake then fails while plain HTTP
// keeps working. Closing both returned listeners closes ln.
func SplitTLS(ln net.Listener, tlsConf *tls.Config) (plain, secure net.Listener) {
	s := &splitListener{root: ln, conf: tlsConf, pending: map[net.Conn]struct{}{}, open: 2, done: make(chan struct{})}
	s.plain = &splitChild{parent: s, ch: make(chan net.Conn), closed: make(chan struct{})}
	s.secure = &splitChild{parent: s, ch: make(chan net.Conn), closed: make(chan struct{})}
	go s.acceptLoop()
	return s.plain, s.secure
}

type splitListener struct {
	root          net.Listener
	conf          *tls.Config
	plain, secure *splitChild

	mu       sync.Mutex
	pending  map[net.Conn]struct{} // accepted, first byte not read yet; nil once stopped
	open     int                   // children not closed yet
	err      error                 // why the root stopped accepting
	done     chan struct{}         // closed once the root is closed
	doneOnce sync.Once
}

func (s *splitListener) acceptLoop() {
	var delay time.Duration
	for {
		c, err := s.root.Accept()
		if err != nil {
			// Anything but a closed listener is retried after a pause, as net/http's own Serve does: out
			// of descriptors (EMFILE, ENFILE) is no timeout, and stopping on it would end the listener,
			// and with it the daemon, at the moment of load it should survive.
			if !errors.Is(err, net.ErrClosed) {
				// (Spelled out: package server has an int min of its own.)
				if delay *= 2; delay < 5*time.Millisecond {
					delay = 5 * time.Millisecond
				} else if delay > time.Second {
					delay = time.Second
				}
				select {
				case <-time.After(delay):
					continue
				case <-s.done:
				}
			}
			s.stop(err)
			return
		}
		delay = 0
		s.mu.Lock()
		if s.pending == nil {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.pending[c] = struct{}{}
		s.mu.Unlock()
		go s.route(c)
	}
}

// route reads c's first byte and hands c to the listener that serves it.
func (s *splitListener) route(c net.Conn) {
	var first [1]byte
	_ = c.SetReadDeadline(time.Now().Add(splitPeekTimeout))
	_, err := io.ReadFull(c, first[:])
	_ = c.SetReadDeadline(time.Time{})
	s.mu.Lock()
	_, still := s.pending[c]
	delete(s.pending, c)
	s.mu.Unlock()
	if !still {
		return // stop closed it while the read was in progress
	}
	if err != nil {
		_ = c.Close()
		return
	}
	pc := &peekedConn{Conn: c, first: first[0], has: true}
	child := s.plain
	var out net.Conn = pc
	if first[0] == tlsRecordHandshake {
		child = s.secure
		out = tls.Server(pc, s.conf)
	}
	select {
	case child.ch <- out:
	case <-child.closed:
		_ = out.Close()
	case <-s.done:
		_ = out.Close()
	}
}

// stop closes the root and every connection still waiting to be routed.
func (s *splitListener) stop(err error) {
	s.doneOnce.Do(func() {
		s.mu.Lock()
		s.err = err
		pending := s.pending
		s.pending = nil
		s.mu.Unlock()
		close(s.done)
		_ = s.root.Close()
		for c := range pending {
			_ = c.Close()
		}
	})
}

func (s *splitListener) childClosed() {
	s.mu.Lock()
	s.open--
	last := s.open <= 0
	s.mu.Unlock()
	if last {
		s.stop(net.ErrClosed)
	}
}

// splitChild is one side of the split: what an http.Server serves.
type splitChild struct {
	parent    *splitListener
	ch        chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

func (l *splitChild) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	case <-l.parent.done:
		l.parent.mu.Lock()
		err := l.parent.err
		l.parent.mu.Unlock()
		if err == nil {
			err = net.ErrClosed
		}
		return nil, err
	}
}

// Close is idempotent: http.Server.Shutdown and Close may both call it.
func (l *splitChild) Close() error {
	l.closeOnce.Do(func() {
		close(l.closed)
		l.parent.childClosed()
	})
	return nil
}

func (l *splitChild) Addr() net.Addr { return l.parent.root.Addr() }

// peekedConn gives back the byte routing read before anything else is read from the connection.
// Only one goroutine reads a connection at a time (the server's), so the flag needs no lock.
type peekedConn struct {
	net.Conn
	first byte
	has   bool
}

func (c *peekedConn) Read(p []byte) (int, error) {
	if c.has && len(p) > 0 {
		p[0] = c.first
		c.has = false
		return 1, nil
	}
	return c.Conn.Read(p)
}

// CloseWrite and ReadFrom pass through as limitedConn's do (connlimit.go): net/http asks for them by
// interface.
func (c *peekedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *peekedConn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(struct{ io.Writer }{c.Conn}, r)
}
