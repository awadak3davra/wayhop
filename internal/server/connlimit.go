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
// A device can hold several IPv4 addresses too, and eight of them are the whole total. So when the total
// is taken, a client that holds less than another gets a place at the cost of the client that holds the
// most: its oldest connection is closed. The same inside a /64 whose share is taken, where four
// addresses of one device were enough to keep the rest of the LAN out over IPv6.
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
	perPrefix    map[string]int          // IPv6 /64 -> connections, made on first use
	total        int                     // connections counted against maxTotal: all but the router's own
	open         map[*limitedConn]uint64 // those connections, by the order they came in
	seq          uint64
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
		lc := &limitedConn{Conn: c, limiter: l, client: client, prefix: prefix, own: own}
		l.mu.Lock()
		refused := l.perClient[client] >= l.maxPerClient
		within := "" // the /64 the place has to come from, when its share is what is taken
		if prefix != "" && l.perPrefix[prefix] >= l.prefixShare() {
			within = prefix
		}
		var out *limitedConn
		if !refused && !own && (within != "" || l.total >= l.maxTotal) {
			if out = l.victimLocked(client, within); out != nil {
				l.releaseLocked(out)
			}
			refused = out == nil
		}
		if refused {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		if !own {
			l.total++
			if l.open == nil {
				l.open = map[*limitedConn]uint64{}
			}
			l.seq++
			l.open[lc] = l.seq
		}
		l.perClient[client]++
		if prefix != "" {
			if l.perPrefix == nil {
				l.perPrefix = map[string]int{}
			}
			l.perPrefix[prefix]++
		}
		l.mu.Unlock()
		if out != nil {
			_ = out.Conn.Close()
		}
		return lc, nil
	}
}

// victimLocked is the oldest connection of the client that holds the most, when that is more than
// client would hold with one more; nil otherwise, so two clients never take a place from each other in
// turns. within, when set, looks only at that /64.
func (l *connLimiter) victimLocked(client, within string) *limitedConn {
	var out *limitedConn
	most := l.perClient[client] + 1
	for c, seq := range l.open {
		if within != "" && c.prefix != within {
			continue
		}
		if n := l.perClient[c.client]; n > most || out != nil && n == most && seq < l.open[out] {
			out, most = c, n
		}
	}
	return out
}

// releaseLocked takes c out of the counts, once.
func (l *connLimiter) releaseLocked(c *limitedConn) {
	if c.released {
		return
	}
	c.released = true
	if !c.own {
		l.total--
		delete(l.open, c)
	}
	if l.perClient[c.client]--; l.perClient[c.client] <= 0 {
		delete(l.perClient, c.client)
	}
	if c.prefix != "" {
		if l.perPrefix[c.prefix]--; l.perPrefix[c.prefix] <= 0 {
			delete(l.perPrefix, c.prefix)
		}
	}
}

type limitedConn struct {
	net.Conn
	limiter  *connLimiter
	client   string
	prefix   string
	own      bool
	released bool // under limiter.mu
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
	c.limiter.mu.Lock()
	c.limiter.releaseLocked(c)
	c.limiter.mu.Unlock()
	return c.Conn.Close()
}
