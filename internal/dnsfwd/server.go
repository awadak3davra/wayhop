package dnsfwd

import (
	"bytes"
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	defaultTimeout      = 2 * time.Second
	defaultCacheEntries = 2048
	defaultCacheBytes   = 4 << 20  // the cache's memory budget on a 256 MB router
	maxCachedAnswer     = 16 << 10 // larger answers are passed on and not kept
	defaultMaxInflight  = 128
	defaultMaxTTL       = 86400
	maxTCPConnections   = 64
	maxUDPWorkers       = 256 // UDP queries answered at once; more are dropped and the client retries
	tcpIdleTimeout      = 10 * time.Second
)

// Upstream describes one DNS transport endpoint.
type Upstream struct {
	Tag   string
	Type  string
	Addr  string
	SNI   string
	Path  string
	Iface string
	// Names, when set, are the only names this upstream is asked for (dotted, lower case).
	Names []string
}

// Config controls listeners, caching, failover, and socket binding.
type Config struct {
	Listen       string
	Upstreams    []Upstream
	Timeout      time.Duration
	CacheEntries int
	CacheBytes   int // byte budget of the cached answers, default 4 MiB
	MaxInflight  int
	MinTTL       uint32
	MaxTTL       uint32
	Control      func(iface string) func(network, address string, c syscall.RawConn) error
	Now          func() time.Time
	// Handler, when set, sees every valid query before the cache and the upstreams. A reply it
	// returns with handled=true goes to the client as is (the client's ID already in it) and is not
	// cached; handled=false resolves the query as usual.
	Handler func(ctx context.Context, query []byte) (reply []byte, handled bool)
	// Strategy is the DNS plane's address-family strategy (strategy.go): "" or prefer_* pass answers
	// through, ipv4_only / ipv6_only leave the other family out of every reply.
	Strategy string
	// OnAnswer, when set, is told the name asked (dotted, lower case, no trailing dot) and the A and
	// AAAA addresses of every answer an upstream gave, as the client receives it. It runs on the query's
	// goroutine and must not block. Answers served from the cache were told when they were fetched.
	OnAnswer func(name string, addrs []netip.Addr)
}

// Stats is a point-in-time snapshot of server counters.
type Stats struct {
	Queries     uint64
	CacheHits   uint64
	Failures    uint64
	ServFail    uint64
	PerUpstream map[string]UpstreamStats
}

// UpstreamStats records transport health for one upstream tag.
type UpstreamStats struct {
	OK        uint64
	Failed    uint64
	LastError string
	LastOK    time.Time
	Down      bool
}

// Exchanger performs one DNS wire-format exchange.
type Exchanger interface {
	Exchange(ctx context.Context, query []byte) ([]byte, error)
	Close() error
}

type upstreamState struct {
	ex          Exchanger
	names       map[string]bool // nil: asked for every name
	tag         string
	failures    int
	downUntil   time.Time
	nextBackoff time.Duration
	stat        UpstreamStats
}

type cacheEntry struct {
	key       string
	msg       []byte
	positions []rrInfo
	stored    time.Time
	expires   time.Time
}

type flight struct {
	done    chan struct{}
	msg     []byte
	err     error
	waiters int
}

// Server owns the listeners, cache, and upstream exchangers.
type Server struct {
	cfg        Config
	now        func() time.Time
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	upstreams  []*upstreamState
	queries    uint64
	cacheHits  uint64
	failures   uint64
	servfail   uint64
	cache      map[string]*list.Element
	lru        *list.List
	cacheBytes int
	flights    map[string]*flight
	udp        net.PacketConn
	tcp        net.Listener
	conns      map[net.Conn]struct{}
	tcpSem     chan struct{}
	udpSem     chan struct{}
	started    bool
	closed     bool
	closeDone  chan struct{}
	closeErr   error
	wg         sync.WaitGroup
}

// New validates cfg and constructs all configured exchangers.
func New(cfg Config) (*Server, error) {
	prepared, err := prepareConfig(cfg)
	if err != nil {
		return nil, err
	}
	exchangers := make([]Exchanger, 0, len(prepared.Upstreams))
	for _, upstream := range prepared.Upstreams {
		ex, err := newExchanger(upstream, prepared.Control)
		if err != nil {
			for _, opened := range exchangers {
				_ = opened.Close()
			}
			return nil, fmt.Errorf("dnsfwd: upstream %q: %w", upstream.Tag, err)
		}
		exchangers = append(exchangers, ex)
	}
	return newPreparedServer(prepared, exchangers)
}

// newServerWithExchangers is the test seam for the transport-independent core.
func newServerWithExchangers(cfg Config, exchangers []Exchanger) (*Server, error) {
	prepared, err := prepareConfig(cfg)
	if err != nil {
		return nil, err
	}
	return newPreparedServer(prepared, exchangers)
}

func newPreparedServer(cfg Config, exchangers []Exchanger) (*Server, error) {
	if len(exchangers) == 0 || len(exchangers) != len(cfg.Upstreams) {
		return nil, errors.New("dnsfwd: exchanger count must match upstreams")
	}
	states := make([]*upstreamState, len(exchangers))
	for i, ex := range exchangers {
		if ex == nil {
			return nil, errors.New("dnsfwd: nil exchanger")
		}
		states[i] = &upstreamState{ex: ex, tag: cfg.Upstreams[i].Tag, nextBackoff: 30 * time.Second}
		for _, n := range cfg.Upstreams[i].Names {
			if states[i].names == nil {
				states[i].names = map[string]bool{}
			}
			states[i].names[n] = true
		}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:       cfg,
		now:       now,
		ctx:       ctx,
		cancel:    cancel,
		upstreams: states,
		flights:   make(map[string]*flight),
		conns:     make(map[net.Conn]struct{}),
		tcpSem:    make(chan struct{}, maxTCPConnections),
		udpSem:    make(chan struct{}, maxUDPWorkers),
		closeDone: make(chan struct{}),
	}
	if cfg.CacheEntries >= 0 {
		s.cache = make(map[string]*list.Element)
		s.lru = list.New()
	}
	return s, nil
}

func prepareConfig(cfg Config) (Config, error) {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:5354"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.Timeout < 0 {
		return Config{}, errors.New("dnsfwd: negative timeout")
	}
	if cfg.CacheEntries == 0 {
		cfg.CacheEntries = defaultCacheEntries
	}
	if cfg.CacheBytes <= 0 {
		cfg.CacheBytes = defaultCacheBytes
	}
	if cfg.MaxInflight == 0 {
		cfg.MaxInflight = defaultMaxInflight
	}
	if cfg.MaxInflight < 0 {
		return Config{}, errors.New("dnsfwd: negative MaxInflight")
	}
	if cfg.MaxTTL == 0 {
		cfg.MaxTTL = defaultMaxTTL
	}
	if cfg.MinTTL > cfg.MaxTTL {
		return Config{}, errors.New("dnsfwd: MinTTL exceeds MaxTTL")
	}
	if len(cfg.Upstreams) == 0 {
		return Config{}, errors.New("dnsfwd: no upstreams")
	}
	strategy, err := normalizeStrategy(cfg.Strategy)
	if err != nil {
		return Config{}, err
	}
	cfg.Strategy = strategy
	cfg.Upstreams = append([]Upstream(nil), cfg.Upstreams...)
	for i := range cfg.Upstreams {
		up := &cfg.Upstreams[i]
		up.Type = strings.ToLower(up.Type)
		var defaultPort string
		switch up.Type {
		case "udp", "tcp":
			defaultPort = "53"
		case "tls":
			defaultPort = "853"
		case "https":
			defaultPort = "443"
		default:
			return Config{}, fmt.Errorf("dnsfwd: unsupported upstream type %q", up.Type)
		}
		if up.Iface != "" && cfg.Control == nil {
			return Config{}, fmt.Errorf("dnsfwd: upstream %q has Iface without Control", up.Tag)
		}
		addr, host, err := normalizeAddr(up.Addr, defaultPort)
		if err != nil {
			return Config{}, fmt.Errorf("dnsfwd: upstream %q: %w", up.Tag, err)
		}
		up.Addr = addr
		if up.Type == "tls" || up.Type == "https" {
			if up.SNI == "" {
				if net.ParseIP(host) != nil {
					return Config{}, fmt.Errorf("dnsfwd: upstream %q needs SNI with an IP address", up.Tag)
				}
				up.SNI = host
			}
		}
		if up.Type == "https" {
			if up.Path == "" {
				up.Path = "/dns-query"
			}
			if !strings.HasPrefix(up.Path, "/") {
				return Config{}, fmt.Errorf("dnsfwd: upstream %q path must start with /", up.Tag)
			}
		}
	}
	return cfg, nil
}

func normalizeAddr(addr, defaultPort string) (string, string, error) {
	if addr == "" {
		return "", "", errors.New("empty upstream address")
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if host == "" || port == "" {
			return "", "", errors.New("invalid upstream address")
		}
		return net.JoinHostPort(host, port), host, nil
	}
	host := addr
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]")
	} else if strings.Contains(addr, ":") && net.ParseIP(addr) == nil {
		return "", "", fmt.Errorf("invalid upstream address %q", addr)
	}
	if host == "" {
		return "", "", errors.New("empty upstream host")
	}
	return net.JoinHostPort(host, defaultPort), host, nil
}

// Start binds UDP and TCP on the same port and starts serving.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	if s.started {
		return errors.New("dnsfwd: server already started")
	}
	tcp, udp, err := listenBoth(s.cfg.Listen)
	// Asked for any port, the system picks one that is free for TCP; for UDP it may be taken.
	for i := 0; err != nil && i < 20 && strings.HasSuffix(s.cfg.Listen, ":0"); i++ {
		tcp, udp, err = listenBoth(s.cfg.Listen)
	}
	if err != nil {
		return err
	}
	s.tcp = tcp
	s.udp = udp
	s.started = true
	s.wg.Add(2)
	go s.serveTCP()
	go s.serveUDP()
	return nil
}

// listenBoth binds one address for TCP and UDP.
func listenBoth(addr string) (net.Listener, net.PacketConn, error) {
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("dnsfwd: listen TCP: %w", err)
	}
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		_ = tcp.Close()
		return nil, nil, fmt.Errorf("dnsfwd: listen UDP: %w", err)
	}
	return tcp, udp, nil
}

// Addr returns the bound UDP and TCP addresses, or nil before Start.
func (s *Server) Addr() (udp, tcp net.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.udp != nil {
		udp = s.udp.LocalAddr()
	}
	if s.tcp != nil {
		tcp = s.tcp.Addr()
	}
	return udp, tcp
}

func (s *Server) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, maxUDPQuery+1)
	for {
		n, addr, err := s.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		if n > maxUDPQuery {
			continue
		}
		select {
		case s.udpSem <- struct{}{}:
		default:
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			<-s.udpSem
			return
		}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer func() { <-s.udpSem; s.wg.Done() }()
			msg, err := s.Resolve(s.ctx, query)
			if err != nil || msg == nil {
				return
			}
			if len(msg) > 512 {
				if info, parseErr := parseQuery(query); parseErr == nil && len(msg) > info.udpSize {
					msg = truncatedResponse(query, info)
				}
			}
			_, _ = s.udp.WriteTo(msg, addr)
		}()
	}
}

func (s *Server) serveTCP() {
	defer s.wg.Done()
	for {
		select {
		case s.tcpSem <- struct{}{}:
		case <-s.ctx.Done():
			return
		}
		conn, err := s.tcp.Accept()
		if err != nil {
			<-s.tcpSem
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			<-s.tcpSem
			return
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.handleTCP(conn)
	}
}

func (s *Server) handleTCP(conn net.Conn) {
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		<-s.tcpSem
		s.wg.Done()
	}()
	var header [2]byte
	for {
		_ = conn.SetDeadline(time.Now().Add(tcpIdleTimeout))
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(header[:]))
		if size == 0 {
			continue
		}
		query := make([]byte, size)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		msg, err := s.Resolve(s.ctx, query)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		if len(msg) > 65535 {
			return
		}
		binary.BigEndian.PutUint16(header[:], uint16(len(msg)))
		if _, err := conn.Write(header[:]); err != nil {
			return
		}
		if _, err := conn.Write(msg); err != nil {
			return
		}
	}
}

// Resolve validates and resolves one wire-format query without using a listener.
func (s *Server) Resolve(ctx context.Context, query []byte) (reply []byte, err error) {
	// One malformed packet must cost one answer, not the daemon: the household's DNS (native resolver)
	// and every FakeIP name ride on this process. A panic in a parser or a handler becomes SERVFAIL.
	defer func() {
		if p := recover(); p != nil {
			log.Printf("dnsfwd: query handling panicked: %v", p)
			reply, err = nil, fmt.Errorf("dnsfwd: internal error")
		}
	}()
	if !s.beginQuery() {
		return nil, net.ErrClosed
	}
	defer s.wg.Done()
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.ctx, cancel)
	defer func() {
		stop()
		cancel()
	}()

	s.mu.Lock()
	s.queries++
	s.mu.Unlock()
	info, err := parseQuery(query)
	if err != nil {
		if errors.Is(err, errShortQuery) {
			return nil, err
		}
		return errorResponse(query, 0, 1), nil
	}
	if s.cfg.Handler != nil {
		if msg, handled := s.cfg.Handler(ctx, query); handled {
			return msg, nil
		}
	}
	// The family the strategy leaves out is answered here, with no upstream round trip: whatever the
	// upstream said, the client would get no address of it.
	if drop := droppedType(s.cfg.Strategy); drop != 0 && info.qtype == drop {
		return emptyAnswer(query, info), nil
	}
	if msg, ok := s.cacheGet(info); ok {
		return withQuestion(msg, query, info), nil
	}

	s.mu.Lock()
	for {
		existing := s.flights[info.key]
		if existing == nil {
			break
		}
		existing.waiters++
		s.mu.Unlock()
		select {
		case <-existing.done:
			if existing.err == nil {
				return withQuestion(responseWithID(existing.msg, info.id), query, info), nil
			}
			// The leader's caller gave up (its own context): this waiter's is still live, so it asks
			// again rather than failing with someone else's cancellation.
			if !errors.Is(existing.err, context.Canceled) && !errors.Is(existing.err, context.DeadlineExceeded) || ctx.Err() != nil {
				return nil, existing.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		s.mu.Lock()
	}
	if len(s.flights) >= s.cfg.MaxInflight {
		s.servfail++
		s.mu.Unlock()
		return errorResponse(query, info.questionEnd, 2), nil
	}
	// What the waiters get unless the exchange below comes back: the flight ends however this ends. A
	// panic in an exchanger or in the cache is recovered above, but with the flight left registered
	// the name was never asked again, and every later query for it waited for good on a channel nobody
	// would close, each holding one of the UDP slots until none were left.
	current := &flight{done: make(chan struct{}), err: errFlightLost}
	s.flights[info.key] = current
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.flights, info.key)
		close(current.done)
		s.mu.Unlock()
	}()

	msg, err := s.exchange(ctx, query, info)
	if err == nil {
		// Before the cache: what it keeps, and what the waiters on this flight get, is the filtered reply.
		msg = applyStrategy(s.cfg.Strategy, query, info, msg)
		s.cacheStore(info, msg)
		if s.cfg.OnAnswer != nil && (info.qtype == 1 || info.qtype == 28) {
			if addrs := answerAddrs(msg); len(addrs) > 0 {
				s.cfg.OnAnswer(dottedName(info.qname), addrs)
			}
		}
	}
	current.msg, current.err = msg, err // read by waiters only after done is closed
	if err != nil {
		return nil, err
	}
	return withQuestion(append([]byte(nil), msg...), query, info), nil
}

// errFlightLost is what a query waiting on another's exchange gets when that exchange never returned.
var errFlightLost = errors.New("dnsfwd: internal error")

func (s *Server) beginQuery() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.wg.Add(1)
	return true
}

// withQuestion puts the caller's own question bytes into a shared or cached response: the names are
// equal but for case, and a client checking the echo (0x20 randomisation) expects its own spelling.
func withQuestion(msg, query []byte, info queryInfo) []byte {
	if info.questionEnd <= dnsHeaderLen || len(msg) < info.questionEnd || len(query) < info.questionEnd ||
		!bytes.EqualFold(msg[dnsHeaderLen:info.questionEnd], query[dnsHeaderLen:info.questionEnd]) {
		return msg
	}
	copy(msg[dnsHeaderLen:info.questionEnd], query[dnsHeaderLen:info.questionEnd])
	return msg
}

func responseWithID(msg []byte, id uint16) []byte {
	out := append([]byte(nil), msg...)
	if len(out) >= 2 {
		binary.BigEndian.PutUint16(out[:2], id)
	}
	return out
}

// upstreamsFor is the upstreams asked for this question, in order.
func (s *Server) upstreamsFor(info queryInfo) []*upstreamState {
	out := make([]*upstreamState, 0, len(s.upstreams))
	for _, up := range s.upstreams {
		if up.names == nil || up.names[strings.ToLower(dottedName(info.qname))] {
			out = append(out, up)
		}
	}
	return out
}

func (s *Server) exchange(ctx context.Context, query []byte, info queryInfo) ([]byte, error) {
	now := s.now()
	upstreams := s.upstreamsFor(info)
	s.mu.Lock()
	allDown := true
	for _, up := range upstreams {
		if !now.Before(up.downUntil) {
			allDown = false
			break
		}
	}
	s.mu.Unlock()

	for _, up := range upstreams {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		s.mu.Lock()
		down := now.Before(up.downUntil)
		s.mu.Unlock()
		if down && !allDown {
			continue
		}
		attemptCtx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
		msg, err := up.ex.Exchange(attemptCtx, query)
		cancel()
		if err == nil && !validResponse(info, msg) {
			err = errors.New("invalid DNS response")
		}
		answered := false
		if err == nil {
			switch msg[3] & 0x0f {
			case 2:
				err, answered = errors.New("upstream returned SERVFAIL"), true
			case 5:
				err, answered = errors.New("upstream returned REFUSED"), true
			}
		}
		if err != nil {
			// An upstream that answers SERVFAIL or REFUSED for one name is up; only transport failures
			// count toward taking it down. A query that never got a DoT connection was not attempted.
			s.recordFailure(up, err, !answered && !errors.Is(err, errNotAttempted))
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		s.recordSuccess(up)
		return responseWithID(msg, info.id), nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.Lock()
	s.failures++
	s.servfail++
	s.mu.Unlock()
	return errorResponse(query, info.questionEnd, 2), nil
}

func (s *Server) recordFailure(up *upstreamState, err error, transport bool) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	up.stat.Failed++
	up.stat.LastError = err.Error()
	if !transport {
		return
	}
	up.failures++
	if up.failures >= 3 && !now.Before(up.downUntil) {
		up.downUntil = now.Add(up.nextBackoff)
		up.nextBackoff *= 2
		if up.nextBackoff > 5*time.Minute {
			up.nextBackoff = 5 * time.Minute
		}
	}
	up.stat.Down = now.Before(up.downUntil)
}

func (s *Server) recordSuccess(up *upstreamState) {
	s.mu.Lock()
	up.failures = 0
	up.downUntil = time.Time{}
	up.nextBackoff = 30 * time.Second
	up.stat.OK++
	up.stat.LastOK = s.now()
	up.stat.Down = false
	s.mu.Unlock()
}

func (s *Server) cacheGet(info queryInfo) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cache == nil {
		return nil, false
	}
	element := s.cache[info.key]
	if element == nil {
		return nil, false
	}
	entry := element.Value.(*cacheEntry)
	now := s.now()
	if !now.Before(entry.expires) {
		s.removeCacheElement(element)
		return nil, false
	}
	s.lru.MoveToFront(element)
	s.cacheHits++
	elapsed := now.Sub(entry.stored) / time.Second
	if elapsed < 0 {
		elapsed = 0
	}
	seconds := uint32(elapsed)
	msg := responseWithID(entry.msg, info.id)
	for _, rr := range entry.positions {
		if rr.typ == 41 {
			continue
		}
		ttl := binary.BigEndian.Uint32(msg[rr.ttlOffset : rr.ttlOffset+4])
		if ttl > seconds {
			ttl -= seconds
		} else {
			ttl = 0
		}
		binary.BigEndian.PutUint32(msg[rr.ttlOffset:rr.ttlOffset+4], ttl)
	}
	return msg, true
}

func (s *Server) cacheStore(info queryInfo, msg []byte) {
	if s.cfg.CacheEntries < 0 || len(msg) > maxCachedAnswer {
		return
	}
	ttl, positions, ok := cacheTTL(msg, s.cfg.MinTTL, s.cfg.MaxTTL)
	if !ok {
		return
	}
	now := s.now()
	stored := responseWithID(msg, info.id)
	entry := &cacheEntry{key: info.key, msg: stored, positions: positions, stored: now, expires: now.Add(time.Duration(ttl) * time.Second)}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cache == nil {
		return
	}
	if old := s.cache[info.key]; old != nil {
		s.removeCacheElement(old)
	}
	element := s.lru.PushFront(entry)
	s.cache[info.key] = element
	s.cacheBytes += entry.size()
	for len(s.cache) > s.cfg.CacheEntries || s.cacheBytes > s.cfg.CacheBytes {
		s.removeCacheElement(s.lru.Back())
	}
}

func (s *Server) removeCacheElement(element *list.Element) {
	if element == nil {
		return
	}
	entry := element.Value.(*cacheEntry)
	delete(s.cache, entry.key)
	s.lru.Remove(element)
	s.cacheBytes -= entry.size()
}

// size is what an entry costs: the answer, its key and the TTL positions.
func (e *cacheEntry) size() int {
	return len(e.msg) + len(e.key) + int(unsafe.Sizeof(rrInfo{}))*cap(e.positions)
}

// Stats returns a deep copy safe for concurrent callers.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := Stats{
		Queries:     s.queries,
		CacheHits:   s.cacheHits,
		Failures:    s.failures,
		ServFail:    s.servfail,
		PerUpstream: make(map[string]UpstreamStats, len(s.upstreams)),
	}
	for _, up := range s.upstreams {
		stat := out.PerUpstream[up.tag]
		stat.OK += up.stat.OK
		stat.Failed += up.stat.Failed
		if up.stat.LastOK.After(stat.LastOK) {
			stat.LastOK = up.stat.LastOK
		}
		if up.stat.LastError != "" {
			stat.LastError = up.stat.LastError
		}
		stat.Down = stat.Down || now.Before(up.downUntil)
		out.PerUpstream[up.tag] = stat
	}
	return out
}

// Close cancels exchanges, closes sockets, joins goroutines, and closes exchangers.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		done := s.closeDone
		s.mu.Unlock()
		<-done
		return s.closeErr
	}
	s.closed = true
	s.cancel()
	udp, tcp := s.udp, s.tcp
	connections := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		connections = append(connections, conn)
	}
	s.mu.Unlock()

	var errs []error
	if udp != nil {
		if err := udp.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if tcp != nil {
		if err := tcp.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	for _, conn := range connections {
		_ = conn.Close()
	}
	s.wg.Wait()
	for _, up := range s.upstreams {
		if err := up.ex.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	s.mu.Lock()
	s.closeErr = errors.Join(errs...)
	close(s.closeDone)
	s.mu.Unlock()
	return s.closeErr
}

// portOf is used by tests without exposing listener internals.
func portOf(addr net.Addr) int {
	_, port, _ := net.SplitHostPort(addr.String())
	value, _ := strconv.Atoi(port)
	return value
}
