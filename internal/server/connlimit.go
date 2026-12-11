package server

import (
	"io"
	"net"
	"sync"
)

// The panel is used by a handful of browsers. These bounds are far above that and far below what a
// router's descriptor limit (often 1024) and memory survive.
const (
	maxConnsPerClient = 64
	maxConnsTotal     = 512
)

// LimitConns bounds the connections the panel's listener holds open: at most maxConnsPerClient from
// one address and maxConnsTotal in all. A connection over a bound is closed as it arrives.
//
// The server had timeouts for slow headers and idle connections but no count. A client on the LAN
// could open thousands, each a goroutine and a descriptor of the daemon, until the daemon's own
// opens failed: saving the config, an Apply. The per-client bound is what keeps one client from
// spending everyone's share.
func LimitConns(l net.Listener) net.Listener {
	return &connLimiter{Listener: l, perClient: map[string]int{}, maxPerClient: maxConnsPerClient, maxTotal: maxConnsTotal}
}

type connLimiter struct {
	net.Listener
	mu           sync.Mutex
	perClient    map[string]int
	total        int
	maxPerClient int
	maxTotal     int
}

func (l *connLimiter) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		client := c.RemoteAddr().String()
		if host, _, herr := net.SplitHostPort(client); herr == nil {
			client = host
		}
		l.mu.Lock()
		if l.total >= l.maxTotal || l.perClient[client] >= l.maxPerClient {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.total++
		l.perClient[client]++
		l.mu.Unlock()
		return &limitedConn{Conn: c, limiter: l, client: client}, nil
	}
}

func (l *connLimiter) release(client string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.perClient[client]--; l.perClient[client] <= 0 {
		delete(l.perClient, client)
	}
}

type limitedConn struct {
	net.Conn
	limiter *connLimiter
	client  string
	once    sync.Once
}

// CloseWrite and ReadFrom pass through to the TCP connection. net/http asks a connection for them
// by interface: the half-close before it drops a request that is too large (without it the client
// sees a reset instead of the 413 it was sent), and the kernel's file-to-socket copy.
func (c *limitedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *limitedConn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(struct{ io.Writer }{c.Conn}, r)
}

func (c *limitedConn) Close() error {
	c.once.Do(func() { c.limiter.release(c.client) })
	return c.Conn.Close()
}
