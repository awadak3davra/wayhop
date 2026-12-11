package server

import (
	"io"
	"net"
	"strings"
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
// An IPv6 host picks addresses inside its /64 freely, so counted per address alone eight of them
// were enough to take the whole total and keep the operator out of the panel. A /64 therefore has a
// share too: half the total. It is not the per-address share, because a LAN is one /64 (and every
// link-local peer is in fe80::/64): with all of it in one share of 64, one host's idle connections
// kept every other IPv6 client out. Half the total leaves the other half to IPv4 and other prefixes
// whatever one /64 does. Connections from the router itself (loopback: an SSH tunnel, a local tool)
// have one share of their own outside the total, so whatever the LAN holds, the way in through SSH
// stays open.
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
	perPrefix    map[string]int // IPv6 /64 -> connections, made on first use
	total        int            // connections counted against maxTotal: all but the router's own
	maxPerClient int
	maxPerPrefix int // 0: half of maxTotal
	maxTotal     int
	key          func(net.Addr) (client, prefix string, own bool) // nil: connClient
}

// connLoopback is the one share every connection from the router itself counts in.
const connLoopback = "loopback"

// connClient names the shares a connection counts in, and whether it comes from the router itself:
// its address, and for IPv6 its /64 as well (the prefix the sign-in lockout counts failures by,
// authFailureKey). A link-local peer arrives with its zone (fe80::1%br-lan), which is no part of the
// address.
func connClient(a net.Addr) (client, prefix string, own bool) {
	host := a.String()
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip := net.ParseIP(host)
	switch {
	case ip == nil:
		return host, "", false
	case ip.IsLoopback():
		return connLoopback, "", true
	case ip.To4() != nil:
		return ip.To4().String(), "", false
	}
	return ip.String(), authFailureKey(host), false
}

func (l *connLimiter) prefixShare() int {
	if l.maxPerPrefix > 0 {
		return l.maxPerPrefix
	}
	return max(l.maxTotal/2, 1)
}

func (l *connLimiter) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key := l.key
		if key == nil {
			key = connClient
		}
		client, prefix, own := key(c.RemoteAddr())
		l.mu.Lock()
		if !own && l.total >= l.maxTotal || l.perClient[client] >= l.maxPerClient ||
			prefix != "" && l.perPrefix[prefix] >= l.prefixShare() {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		if !own {
			l.total++
		}
		l.perClient[client]++
		if prefix != "" {
			if l.perPrefix == nil {
				l.perPrefix = map[string]int{}
			}
			l.perPrefix[prefix]++
		}
		l.mu.Unlock()
		return &limitedConn{Conn: c, limiter: l, client: client, prefix: prefix, own: own}, nil
	}
}

func (l *connLimiter) release(client, prefix string, own bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !own {
		l.total--
	}
	if l.perClient[client]--; l.perClient[client] <= 0 {
		delete(l.perClient, client)
	}
	if prefix != "" {
		if l.perPrefix[prefix]--; l.perPrefix[prefix] <= 0 {
			delete(l.perPrefix, prefix)
		}
	}
}

type limitedConn struct {
	net.Conn
	limiter *connLimiter
	client  string
	prefix  string
	own     bool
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
	c.once.Do(func() { c.limiter.release(c.client, c.prefix, c.own) })
	return c.Conn.Close()
}
