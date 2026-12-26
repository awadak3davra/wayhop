package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"wayhop/internal/core"
	"wayhop/internal/generator"
	"wayhop/internal/model"
	"wayhop/internal/ramdir"
)

// feedcore.go carries a list's feed through a connection that only sing-box can carry (VLESS,
// Hysteria2, ...), while the running core does not have it: before the first Apply no core runs, and
// the Apply waits for the feed. A small sing-box of its own holds that one connection and a proxy port
// on loopback for as long as the refresh needs it.
//
//   - One at a time, shared by the feeds refreshed one after another, closed feedCoreIdle after the last.
//   - The proxy port has a random number, user and password, new at every start.
//   - The feed's name goes to the far end inside the proxy request. The helper's own DNS knows the
//     names of the connection's servers and nothing else, so it has nobody to ask about the feed.
//   - Nothing is written to a disk: the config goes in through stdin (core.StartSideCore).

const (
	feedCoreIdle     = 10 * time.Second
	feedCoreStartMax = 10 * time.Second
	// feedProxyTimeout is longer than a direct fetch gets: the connection itself is set up in it.
	feedProxyTimeout = 20 * time.Second

	// What has to be available before the helper starts. Measured on sing-box 1.13.13 and 1.14.3 after a
	// fetch: 5 to 8 MB of its own and 36 to 46 MB of the binary's pages, which a running core of the same
	// binary shares with it. While a core runs, short memory would cost the whole house its routing, so
	// the helper's own part is asked for twice over on top.
	feedCoreMinFree    = 64 << 20
	feedCoreBesideCore = 16 << 20
)

// feedExitError says why a connection could not carry a feed, as opposed to what the source answered.
type feedExitError struct{ msg string }

func (e *feedExitError) Error() string { return e.msg }

func feedExitErrorf(format string, args ...any) error {
	return &feedExitError{fmt.Sprintf(format, args...)}
}

// feedCoreProc is the helper's process: a core.SideCore, or a test's stand-in.
type feedCoreProc interface {
	Alive() bool
	Stop()
	TakeLog() []string
}

// feedCore is the helper of a Server. The zero value is ready.
type feedCore struct {
	once sync.Once
	// turn is held for the length of one fetch, and only its holder touches the fields below.
	turn   chan struct{}
	proc   feedCoreProc
	key    string // the exit it carries, as its config has it
	client *http.Client
	idle   *time.Timer

	// Seams for tests; nil in production.
	start     func(bin string, config []byte) (feedCoreProc, error)
	mem       func() (int64, bool)
	idleAfter time.Duration
}

func (f *feedCore) take(ctx context.Context) error {
	f.once.Do(func() { f.turn = make(chan struct{}, 1) })
	select {
	case f.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return feedExitErrorf("%v", ctx.Err())
	}
}

// release ends one fetch: the helper stays for the next feed, unless the refresh was called off.
func (f *feedCore) release(ctx context.Context) {
	if f.idle != nil {
		f.idle.Stop()
		f.idle = nil
	}
	if ctx.Err() != nil {
		f.close()
	}
	if f.proc != nil {
		after := f.idleAfter
		if after == 0 {
			after = feedCoreIdle
		}
		f.idle = time.AfterFunc(after, f.closeIdle)
	}
	<-f.turn
}

func (f *feedCore) closeIdle() {
	select {
	case f.turn <- struct{}{}:
		f.close()
		<-f.turn
	default: // taken again, and its release sets the next timer
	}
}

// close stops the helper. The caller holds the turn.
func (f *feedCore) close() {
	if f.proc != nil {
		f.proc.Stop()
		f.client.CloseIdleConnections()
	}
	f.proc, f.key, f.client = nil, "", nil
}

// fetchThroughCore runs fetch through e in the helper.
func (s *Server) fetchThroughCore(ctx context.Context, e *model.Endpoint, fetch func(context.Context, *http.Client) error) error {
	f := &s.feedCore
	if err := f.take(ctx); err != nil {
		return err
	}
	defer f.release(ctx)
	if err := s.readyFeedCore(ctx, e); err != nil {
		return err
	}
	f.proc.TakeLog()
	err := fetch(ctx, f.client)
	if err == nil || errors.Is(err, errFarHost) {
		return err
	}
	// The proxy answers a CONNECT before it dials, and a plain request it could not pass on with a 502 of
	// its own, so neither says why. The core does, in its log, a moment after it closed.
	for range 6 {
		if why := feedCoreReason(f.proc.TakeLog(), e); why != "" {
			return feedExitErrorf("%s", why)
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return farFetchError(err)
}

// errFarSilent is a connection that took the request and brought nothing back: a server that is up and
// does not accept this key or user closes it without a word.
var errFarSilent = errors.New("no answer came through it")

// farFetchError tells a fetch that got no answer through a proxy port from the source's own answer.
func farFetchError(err error) error {
	var ue *url.Error
	switch {
	case !errors.As(err, &ue) || errors.Is(err, errFarHost):
		return err
	case errors.Is(ue.Err, io.EOF) || errors.Is(ue.Err, io.ErrUnexpectedEOF):
		return feedExitErrorf("%v", errFarSilent)
	}
	return feedExitErrorf("%v", ue.Err)
}

// readyFeedCore makes sure the helper runs and carries e. The caller holds the turn.
func (s *Server) readyFeedCore(ctx context.Context, e *model.Endpoint) error {
	f, c := &s.feedCore, s.config()
	if c.Demo {
		return feedExitErrorf("the demo starts no proxy core")
	}
	exit, err := feedCoreExit(e, s.coreVersion(c))
	if err != nil {
		return err
	}
	key, err := json.Marshal(exit)
	if err != nil {
		return err
	}
	if f.proc != nil && f.key == string(key) && f.proc.Alive() {
		return nil
	}
	f.close()
	if f.start == nil && !core.New(c.SingBox.Bin, "").Available() {
		return feedExitErrorf("sing-box is not installed")
	}
	if err := s.feedCoreMemory(); err != nil {
		return err
	}
	names := generator.TunnelNames(&model.Profile{Endpoints: []model.Endpoint{*e}})
	found := lookupTunnels(ctx, names)
	if len(names) != 0 && len(found) == 0 {
		return feedExitErrorf("the name of its server was not found")
	}
	start := f.start
	if start == nil {
		start = func(bin string, config []byte) (feedCoreProc, error) {
			dir, _ := ramdir.Resolve(c.Flash.RuntimeDir)
			return core.StartSideCore(bin, dir, config)
		}
	}
	for try := 0; ; try++ {
		port, err := freeLoopbackPort()
		if err != nil {
			return feedExitErrorf("%v", err)
		}
		user, password := randomHex(8), randomHex(16)
		conf, err := json.Marshal(feedCoreConfig(exit, port, user, password, found))
		if err != nil {
			return err
		}
		proc, err := start(c.SingBox.Bin, conf)
		if err != nil {
			return feedExitErrorf("the proxy core did not start: %v", err)
		}
		if why := feedCoreUp(ctx, proc, port); why != "" {
			proc.Stop()
			if try == 0 && strings.Contains(why, "address already in use") {
				continue // the port was taken between the question and the start
			}
			return feedExitErrorf("the proxy core did not start: %s", hideServer(why, e))
		}
		f.proc, f.key, f.client = proc, string(key), feedProxyClient(port, user, password)
		return nil
	}
}

// feedCoreMemory refuses a helper the router has no room for. Where the free memory cannot be read
// (not Linux) there is no gate.
func (s *Server) feedCoreMemory() error {
	read := s.feedCore.mem
	if read == nil {
		read = ramdir.MemAvailable
	}
	need := int64(feedCoreMinFree)
	if s.singbox != nil && s.singbox.Running() {
		need += feedCoreBesideCore
	}
	if free, ok := read(); ok && free < need {
		return feedExitErrorf("not enough free memory to start a proxy core for it: %d MB free, %d MB needed", free>>20, need>>20)
	}
	return nil
}

// feedCoreUp waits for the helper to listen, and says why it does not.
func feedCoreUp(ctx context.Context, proc feedCoreProc, port int) string {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for end := time.Now().Add(feedCoreStartMax); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if !proc.Alive() {
			lines := proc.TakeLog()
			if len(lines) == 0 {
				return "it ended at once"
			}
			return cutText(coreLogText(lines[len(lines)-1]), 200)
		}
		if ctx.Err() != nil {
			return ctx.Err().Error()
		}
		if conn, err := net.DialTimeout("tcp4", addr, time.Second); err == nil {
			conn.Close()
			if proc.Alive() { // not somebody else's listener on the port
				return ""
			}
		}
	}
	return "it did not open its port in time"
}

// feedExitConfig is one connection as a core's config has it: an outbound, or the endpoint a WireGuard
// connection is.
type feedExitConfig struct {
	Outbounds []map[string]any `json:"outbounds,omitempty"`
	Endpoints []map[string]any `json:"endpoints,omitempty"`
}

// feedCoreExit renders e for this core. Generate is asked rather than one outbound's builder, for what
// it adds and refuses by the core's version.

func feedCoreExit(e *model.Endpoint, coreVersion string) (*feedExitConfig, error) {
	carries := e.Engine == model.EngineSingBox || e.Engine == ""
	if !carries || e.Protocol == model.ProtoOpenVPN || e.Protocol == model.ProtoOpenConnect {
		return nil, feedExitErrorf("this kind of connection cannot be started for one download")
	}
	only := *e
	only.Enabled = true
	res, err := generator.Generate(&model.Profile{Endpoints: []model.Endpoint{only}}, generator.Options{CoreVersion: coreVersion})
	if err != nil {
		return nil, feedExitErrorf("this connection cannot be started, check its settings") // err can quote a key
	}
	raw, err := json.Marshal(res.Config)
	if err != nil {
		return nil, err
	}
	out := &feedExitConfig{}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, err
	}
	other := func(o map[string]any) bool { return o["tag"] != e.ID }
	out.Outbounds, out.Endpoints = slices.DeleteFunc(out.Outbounds, other), slices.DeleteFunc(out.Endpoints, other)
	if len(out.Outbounds)+len(out.Endpoints) != 1 {
		return nil, feedExitErrorf("this kind of connection cannot be started for one download")
	}
	return out, nil
}

// feedCoreConfig is the helper's whole config: exit, one proxy port on loopback, and the names of the
// exit's servers with the addresses the router's resolver gave, which is where the running core asks.
func feedCoreConfig(exit *feedExitConfig, port int, user, password string, names map[string][]netip.Addr) map[string]any {
	hosts := map[string]any{}
	for name, all := range names {
		slices.SortStableFunc(all, func(a, b netip.Addr) int { return a.BitLen() - b.BitLen() }) // IPv4 first
		hosts[name] = all
	}
	servers := []any{map[string]any{"type": "hosts", "tag": "servers", "predefined": hosts}}
	rules := []any{map[string]any{"ip_is_private": true, "action": "reject"}}
	dns := map[string]any{"final": "servers", "strategy": "prefer_ipv4"}
	conf := map[string]any{
		"log": map[string]any{"level": "error", "timestamp": false},
		"inbounds": []any{map[string]any{
			"type": "http", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
			"users": []any{map[string]any{"username": user, "password": password}},
		}},
	}
	tag := ""
	if len(exit.Endpoints) != 0 {
		// WireGuard carries packets, so the feed's name has to become an address on this side: it is asked
		// inside the tunnel, and the address is held to the same rule as one written in the feed's URL.
		tag, _ = exit.Endpoints[0]["tag"].(string)
		conf["endpoints"] = exit.Endpoints
		servers = append(servers, map[string]any{"type": "tcp", "tag": "far", "server": "1.1.1.1", "detour": tag})
		dns["final"] = "far"
		rules = append([]any{map[string]any{"action": "resolve", "server": "far"}}, rules...)
	} else {
		tag, _ = exit.Outbounds[0]["tag"].(string)
		conf["outbounds"] = exit.Outbounds
		if echFromDNS(exit.Outbounds[0]) {
			// The key of an encrypted hello is a DNS record the core fetches by itself, as the running one does.
			servers = append(servers, map[string]any{"type": "local", "tag": "router"})
			dns["rules"] = []any{map[string]any{"query_type": []string{"HTTPS"}, "server": "router"}}
		}
	}
	dns["servers"] = servers
	conf["dns"] = dns
	conf["route"] = map[string]any{
		"rules": rules, "final": tag, "auto_detect_interface": true,
		"default_domain_resolver": map[string]any{"server": "servers"},
	}
	return conf
}

// echFromDNS reports an outbound whose ECH config is looked up at the handshake.
func echFromDNS(outbound map[string]any) bool {
	tls, _ := outbound["tls"].(map[string]any)
	ech, _ := tls["ech"].(map[string]any)
	return ech["enabled"] == true && ech["config"] == nil
}

// feedProxyClient fetches through a proxy port on loopback. The feed's host is resolved at the far end,
// out of blockInternalDial's sight, so what can be told from the URL is refused here, for the first
// request and for every redirect.
func feedProxyClient(port int, user, password string) *http.Client {
	proxy := &url.URL{Scheme: "http", User: url.UserPassword(user, password), Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	return &http.Client{
		Timeout:       feedProxyTimeout,
		Transport:     &farTransport{http.Transport{Proxy: http.ProxyURL(proxy), IdleConnTimeout: fetchIdleTimeout}},
		CheckRedirect: subscriptionRedirect,
	}
}

type farTransport struct{ http.Transport }

func (t *farTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := refuseFarHost(req.URL.Hostname()); err != nil {
		return nil, err
	}
	resp, err := t.Transport.RoundTrip(req)
	if err == nil && req.URL.Scheme == "http" && resp.StatusCode == http.StatusBadGateway {
		resp.Body.Close() // the core's word for a plain request it could not pass on, not the source's
		return nil, errFarSilent
	}
	return resp, err
}

// errFarHost marks a host that is not asked for at the far end of a connection.
var errFarHost = errors.New("refusing to fetch from internal address")

// refuseFarHost refuses a host that is an internal address, this router's or a neighbour's included,
// however it is written, or a name only a home network knows.
func refuseFarHost(host string) error {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	bare, _, _ := strings.Cut(host, "%")
	if ip := net.ParseIP(bare); ip != nil {
		if blockInternalDial("tcp", net.JoinHostPort(ip.String(), "443"), nil) != nil {
			return fmt.Errorf("%w %s", errFarHost, host)
		}
		return nil
	}
	// 127.1, 2130706433 and 0x7f000001 are addresses to a resolver of the C library.
	last := host[strings.LastIndexByte(host, '.')+1:]
	_, err := strconv.ParseUint(last, 0, 64)
	if err == nil || strings.Trim(last, "0123456789") == "" || homeOnlyName(host) {
		return fmt.Errorf("%w %s", errFarHost, host)
	}
	return nil
}

var (
	reCoreLogHead = regexp.MustCompile(`^(?:[A-Z]+\[\d+\]\s*)?(?:\[\d+ [^\]]*\]\s*)?`)
	reCoreDialTo  = regexp.MustCompile(`^connection: open connection to .+? using [^ ]+: `)
	reCoreLookup  = regexp.MustCompile(`^dns: lookup failed for \S+: `)
	reCoreAddress = regexp.MustCompile(`\b(dial|read|write) (tcp|udp)[46]? \S+?(->\S+)?: `)
)

// coreLogText is a line of the core's log without its level and connection number.
func coreLogText(line string) string { return reCoreLogHead.ReplaceAllString(line, "") }

// feedCoreReason is why the helper could not open the connection, "" while its log does not say.
func feedCoreReason(lines []string, e *model.Endpoint) string {
	for _, line := range slices.Backward(lines) {
		text := coreLogText(line)
		switch {
		case reCoreDialTo.MatchString(text):
			return hideServer(reCoreDialTo.ReplaceAllString(text, ""), e)
		case reCoreLookup.MatchString(text): // WireGuard: the name is asked inside the tunnel
			return "the source's name was not found through it: " + hideServer(reCoreLookup.ReplaceAllString(text, ""), e)
		case strings.Contains(text, ": (rejected"):
			return errFarHost.Error() // where that name led
		}
		// The rest is about this side of the proxy: the question whether the port is open, a closed fetch.
	}
	return ""
}

// hideServer takes the server's address, and what signs in to it, out of a reason: the reason is shown
// on the Routing page and by the bot, and people send pictures of both.
func hideServer(text string, e *model.Endpoint) string {
	text = reCoreAddress.ReplaceAllString(text, "$1 $2: ")
	for _, v := range e.Params {
		if v, _ := v.(string); len(v) >= 6 { // a config the core refuses is quoted back
			text = strings.ReplaceAll(text, v, "…")
		}
	}
	for _, a := range e.ServerAddresses() {
		text = strings.ReplaceAll(text, a, "its server")
	}
	return cutText(redactSubscriptionError(text), 200)
}

func cutText(text string, most int) string {
	if len(text) > most {
		return strings.ToValidUTF8(text[:most], "") + "…"
	}
	return text
}

func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	return hex.EncodeToString(b)
}
