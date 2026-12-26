package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"wayhop/internal/dnsfwd"
)

// lookupfallback.go answers WayHop's own lookups when the router's DNS does not.
//
// A router whose only resolver is plain UDP/53 loses every name when the provider drops that port, and
// WayHop with it: list downloads, its own update, DuckDNS and the Telegram bot all stop, though the
// connection itself works. So a lookup of WayHop's own that the router leaves without an answer is
// asked again over HTTPS at a public resolver reached by address, which needs no name to begin with.
//
// It is for WayHop's own requests only: no LAN client is answered from here, and the router's other
// programs (opkg, NTP) still depend on the router's DNS. An answer from the router always stands, a
// refusal of a blocked name included; only silence, SERVFAIL and REFUSED ("I have nobody to ask") are
// asked elsewhere. Nothing is asked elsewhere while any kill switch is set (lookupMayLeave), nor for a
// name only the home network knows (homeOnlyName, homeZones).

const (
	// lookupRouterWait is how long the router's DNS has to itself, or the whole of a shorter try.
	lookupRouterWait = 2 * time.Second
	// lookupBudget is the least time one lookup gets. A try lasts what resolv.conf says: 5 s by default,
	// but KeeneticOS writes "timeout:1", which would end before anybody else is asked.
	lookupBudget = 4 * time.Second
	// lookupSilentFor is how long, after such a silence, both are asked at once instead of waiting again.
	lookupSilentFor = time.Minute
	// lookupStagger is the head start each encrypted resolver has over the next.
	lookupStagger = 800 * time.Millisecond
	// lookupLogEvery spaces the log lines of a router whose DNS comes and goes.
	lookupLogEvery = 10 * time.Minute
)

// lookupFallbackAddrs are asked by address: their certificates name it.
var lookupFallbackAddrs = []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"}

// routerOnlyLookup in a context keeps a lookup at the router's DNS: the caller reports what the router
// itself answers.
type routerOnlyLookup struct{}

// lookupFallback is the state of the encrypted lookups. The zero value is ready.
type lookupFallback struct {
	mu          sync.Mutex
	resolvers   []dnsfwd.Exchanger // made at the first need
	good        int                // the resolver that answered last, asked first
	silentUntil time.Time
	using       bool      // the router's DNS was found silent and has not answered since
	loggedAt    time.Time // the last "does not answer" line
	wait        time.Duration
	zones       []string // the router's own zones, as last read (homeZones)
	zonesAt     time.Time
}

// errLookupHeld: the encrypted resolvers may not be asked just now.
var errLookupHeld = errors.New("a kill switch keeps lookups at the router")

func (f *lookupFallback) list() ([]dnsfwd.Exchanger, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resolvers == nil {
		for _, addr := range lookupFallbackAddrs {
			ex, err := dnsfwd.NewExchanger(dnsfwd.Upstream{Type: "https", Addr: addr, Path: "/dns-query"})
			if err == nil {
				f.resolvers = append(f.resolvers, ex)
			}
		}
	}
	return f.resolvers, f.good
}

// headStart is the router's time alone: none while it was silent a moment ago.
func (f *lookupFallback) headStart(now time.Time) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if now.Before(f.silentUntil) {
		return 0
	}
	if f.wait > 0 {
		return f.wait
	}
	return lookupRouterWait
}

func (f *lookupFallback) routerAnswered() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.silentUntil = time.Time{}
	if f.using {
		f.using = false
		log.Printf("dns: the router's DNS answers WayHop's lookups again")
	}
}

func (f *lookupFallback) answeredInstead(now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Not extended from inside the window: there the router had no time of its own, so losing the race
	// says nothing about it.
	if now.After(f.silentUntil) {
		f.silentUntil = now.Add(lookupSilentFor)
	}
	if !f.using && (f.loggedAt.IsZero() || now.Sub(f.loggedAt) >= lookupLogEvery) {
		f.loggedAt = now
		log.Printf("dns: the router's DNS does not answer; WayHop looks up the addresses of its own downloads over HTTPS until it does (devices on the network still ask the router)")
	}
	f.using = true
}

// patientLookup is ctx with at least lookupBudget left. It outlives a shorter deadline of ctx, never its
// cancellation: the Go resolver takes a reply that comes after its try's deadline, and a caller whose own
// deadline it was has already gone on.
func patientLookup(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) >= lookupBudget {
		return context.WithCancel(ctx)
	}
	longer, cancel := context.WithTimeout(context.WithoutCancel(ctx), lookupBudget)
	stop := context.AfterFunc(ctx, func() {
		if errors.Is(ctx.Err(), context.Canceled) {
			cancel()
		}
	})
	return longer, func() { stop(); cancel() }
}

// exchange answers one query: the router first, the encrypted resolvers when it stays silent and
// mayLeave allows it.
func (f *lookupFallback) exchange(ctx context.Context, router dnsfwd.Exchanger, query []byte, mayLeave func() bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	alone := f.headStart(time.Now())
	if deadline, ok := ctx.Deadline(); ok {
		if left := time.Until(deadline); left < alone {
			alone = left
		}
	}
	ctx, cancel := patientLookup(ctx)
	defer cancel()
	type reply struct {
		msg []byte
		err error
	}
	own, enc := make(chan reply, 1), make(chan reply, 1)
	go func() {
		msg, err := router.Exchange(ctx, query)
		own <- reply{msg, err}
	}()
	timer := time.NewTimer(alone)
	defer timer.Stop()
	asked := false
	ask := func() {
		if !asked {
			asked = true
			go func() {
				msg, err := f.encrypted(ctx, query, mayLeave)
				enc <- reply{msg, err}
			}()
		}
	}
	var fromRouter, fromEncrypted *reply
	for {
		select {
		case r := <-own:
			if r.err == nil && !lookupUnserved(r.msg) {
				f.routerAnswered()
				return withQueryID(r.msg, query), nil
			}
			fromRouter = &r
			ask()
		case <-timer.C:
			ask()
		case r := <-enc:
			if r.err == nil {
				f.answeredInstead(time.Now())
				return withQueryID(r.msg, query), nil
			}
			fromEncrypted = &r
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if fromRouter != nil && fromEncrypted != nil { // nobody answered: what the router said is the result
			return withQueryID(fromRouter.msg, query), fromRouter.err
		}
	}
}

// encrypted asks the resolvers one after another, each with a head start over the next, and returns
// the first answer. mayLeave is asked again before each: a kill switch can be set while the lookup waits.
func (f *lookupFallback) encrypted(ctx context.Context, query []byte, mayLeave func() bool) ([]byte, error) {
	if !mayLeave() {
		return nil, errLookupHeld
	}
	list, first := f.list()
	if len(list) == 0 {
		return nil, errors.New("no encrypted resolver")
	}
	type reply struct {
		i   int
		msg []byte
		err error
	}
	replies := make(chan reply, len(list))
	next, waiting := 0, 0
	start := func() {
		i := (first + next) % len(list)
		next++
		waiting++
		go func() {
			msg, err := list[i].Exchange(ctx, query)
			if err == nil && lookupUnserved(msg) {
				err = errors.New("the resolver could not look the name up")
			}
			replies <- reply{i, msg, err}
		}()
	}
	start()
	tick := time.NewTicker(lookupStagger)
	defer tick.Stop()
	var last error
	for {
		select {
		case r := <-replies:
			waiting--
			if r.err == nil {
				f.mu.Lock()
				f.good = r.i
				f.mu.Unlock()
				return r.msg, nil
			}
			last = r.err
			if next < len(list) && mayLeave() {
				start()
			} else if waiting == 0 {
				f.dropConnections()
				return nil, last
			}
		case <-tick.C:
			if next < len(list) && mayLeave() {
				start()
			}
		case <-ctx.Done():
			f.dropConnections()
			return nil, ctx.Err()
		}
	}
}

// dropConnections closes what is kept open to the resolvers, after a round none of them answered: a
// connection that died with the provider's link would otherwise be tried first the next time.
func (f *lookupFallback) dropConnections() {
	list, _ := f.list()
	for _, ex := range list {
		if c, ok := ex.(interface{ CloseIdleConnections() }); ok {
			c.CloseIdleConnections()
		}
	}
}

// lookupUnserved reports a reply that answers nothing: SERVFAIL or REFUSED, what a resolver with no
// working server of its own says. A name that does not exist is an answer.
func lookupUnserved(msg []byte) bool {
	if len(msg) < 12 {
		return true
	}
	rcode := msg[3] & 0x0f
	return rcode == 2 || rcode == 5
}

func withQueryID(msg, query []byte) []byte {
	if len(msg) >= 2 && len(query) >= 2 {
		msg[0], msg[1] = query[0], query[1]
	}
	return msg
}

// lookupQueryName is the name a query asks for, lower case and without the final dot; "" when the
// message is not a query with one plain name.
func lookupQueryName(query []byte) string {
	if len(query) < 12 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return ""
	}
	var labels []string
	for i := 12; i < len(query); {
		n := int(query[i])
		if n == 0 {
			return strings.ToLower(strings.Join(labels, "."))
		}
		if n > 63 || i+1+n > len(query) {
			return ""
		}
		labels = append(labels, string(query[i+1:i+1+n]))
		i += 1 + n
	}
	return ""
}

// homeOnlyName reports a name no public resolver can know, which must not be told to one.
func homeOnlyName(name string) bool {
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return true // a single label, or nothing readable
	}
	switch name[i+1:] {
	case "lan", "local", "localdomain", "localhost", "home", "internal", "intranet", "corp", "private", "arpa", "onion", "test", "invalid":
		return true
	}
	return inZone(name, "fritz.box")
}

func inZone(name, zone string) bool {
	return name == zone || strings.HasSuffix(name, "."+zone)
}

// Where homeZones reads (variables for tests).
var (
	lookupResolvConf  = "/etc/resolv.conf"
	lookupDnsmasqConf = []string{fastDNSConfGlob, "/opt/etc/dnsmasq.conf", "/etc/dnsmasq.conf"}
)

// homeZones are the zones this router's DNS answers itself or sends to a server of its own: the search
// domains of resolv.conf, and dnsmasq's domain=, local=/x/ and server=/x/. A name in one of them says
// something about the home network, and a public resolver could only deny it. Read when a lookup is
// about to leave, kept for guardUpstreamsTTL.
func (f *lookupFallback) homeZones(now time.Time) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.zonesAt.IsZero() && now.Sub(f.zonesAt) >= 0 && now.Sub(f.zonesAt) < guardUpstreamsTTL {
		return f.zones
	}
	f.zones, f.zonesAt = nil, now
	add := func(z string) {
		z = strings.ToLower(strings.Trim(strings.TrimSpace(z), "."))
		if z != "" && z != "#" {
			f.zones = append(f.zones, z)
		}
	}
	for _, line := range readLines(lookupResolvConf) {
		if w := strings.Fields(line); len(w) > 1 && (w[0] == "search" || w[0] == "domain") {
			for _, z := range w[1:] {
				add(z)
			}
		}
	}
	for _, pattern := range lookupDnsmasqConf {
		files, _ := filepath.Glob(pattern)
		for _, file := range files {
			for _, line := range readLines(file) {
				key, val, _ := strings.Cut(strings.TrimSpace(line), "=")
				switch key {
				case "domain":
					z, _, _ := strings.Cut(val, ",")
					add(z)
				case "local", "server":
					parts := strings.Split(val, "/")
					if len(parts) < 3 || parts[0] != "" || parts[len(parts)-1] == "#" {
						continue
					}
					for _, z := range parts[1 : len(parts)-1] {
						add(z)
					}
				}
			}
		}
	}
	return f.zones
}

// readLines is a small file's lines, nil when it cannot be read.
func readLines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil
	}
	return strings.Split(string(b), "\n")
}

// lookupMayLeave reports whether a lookup of WayHop's own may be asked of a public resolver. Never while
// a kill switch is set, in the running profile or the saved one: a kill-switched name does not fail
// with "no such name" only while the guard's form runs. With the tunnel down and the core up it fails
// with SERVFAIL or silence, exactly what the fallback takes for a router with nobody to ask.
func (s *Server) lookupMayLeave() bool {
	if s.guardFormLive.Load() != nil {
		return false
	}
	if s.store == nil {
		return true
	}
	for _, p := range s.coreOrderProfiles() {
		if killSwitchAny(p) {
			return false
		}
	}
	return true
}

// dialLookup opens the "connection" of one lookup WayHop makes, for the Go resolver's Dial.
func (s *Server) dialLookup(ctx context.Context, network, address string) (net.Conn, error) {
	address = s.routerResolverAddr(address) // the core guard may refuse every name (coreguardrecovery.go)
	if s.guardFormLive.Load() != nil || s.config().Demo || ctx.Value(routerOnlyLookup{}) != nil {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	kind := "udp"
	if strings.HasPrefix(network, "tcp") {
		kind = "tcp"
	}
	router, err := dnsfwd.NewExchanger(dnsfwd.Upstream{Type: kind, Addr: address})
	if err != nil {
		return nil, err
	}
	return &lookupConn{ctx: ctx, ask: func(ctx context.Context, query []byte) ([]byte, error) {
		name := lookupQueryName(query)
		if homeOnlyName(name) {
			msg, err := router.Exchange(ctx, query)
			return withQueryID(msg, query), err
		}
		return s.lookups.exchange(ctx, router, query, func() bool {
			return s.lookupMayLeave() && !slices.ContainsFunc(s.lookups.homeZones(time.Now()), func(z string) bool { return inZone(name, z) })
		})
	}}, nil
}

// lookupConn is the connection the Go resolver writes one query to and reads one reply from. It is no
// net.PacketConn, so the resolver frames both with a two-byte length, as over TCP.
type lookupConn struct {
	ctx   context.Context // carries the try's deadline too
	ask   func(ctx context.Context, query []byte) ([]byte, error)
	mu    sync.Mutex
	query []byte
	reply *bytes.Reader
}

func (c *lookupConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.query = append(c.query, b...)
	return len(b), nil
}

func (c *lookupConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reply == nil {
		if len(c.query) < 2 || len(c.query) != 2+int(binary.BigEndian.Uint16(c.query)) {
			return 0, io.ErrUnexpectedEOF
		}
		msg, err := c.ask(c.ctx, c.query[2:])
		if err != nil {
			return 0, err
		}
		if len(msg) > 65535 {
			return 0, errors.New("dns reply too long")
		}
		c.reply = bytes.NewReader(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...))
	}
	return c.reply.Read(b)
}

// The resolver sets the deadline ctx already has.
func (c *lookupConn) SetDeadline(time.Time) error      { return nil }
func (c *lookupConn) SetReadDeadline(time.Time) error  { return nil }
func (c *lookupConn) SetWriteDeadline(time.Time) error { return nil }
func (c *lookupConn) Close() error                     { return nil }
func (c *lookupConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *lookupConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
