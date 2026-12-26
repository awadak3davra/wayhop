package server

import (
	"context"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wayhop/internal/nativedns"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// coreguardrecovery.go keeps the router able to recover while the core guard's form refuses every
// name (pbr Plan.RefuseAllNames: the default DNS server was reached through a kill-switched tunnel).
// dnsmasq's `address=/#/` answers NXDOMAIN to everyone who asks it, the router's own programs
// included: /etc/resolv.conf on OpenWrt is 127.0.0.1. Left so, WayHop could not download sing-box,
// a list feed or its own update, and the router's NTP client could not set the clock those
// downloads' TLS needs, so nothing would bring the router back but a person.
//
//   - WayHop's own lookups leave dnsmasq out: while the form refuses every name, a lookup the Go
//     resolver would send to the loopback resolver goes to dnsmasq's own upstreams instead
//     (routerResolverAddr). It is the lookup dnsmasq would have forwarded before the refusal, and no
//     LAN client gets an answer from it.
//     The cost: a name only dnsmasq itself knows (a DHCP host under .lan, a split-DNS
//     `server=/x/` zone) does not resolve for WayHop while the bypass is on; LAN clients still get it.
//   - The router's other programs cannot be told apart from LAN clients by dnsmasq, so only the
//     names recovery needs are kept answered (pbr Plan.RefuseAllExcept): the NTP servers the router
//     is set to use and the hosts of its package feeds (reinstalling sing-box). A LAN client asking
//     for one of those names gets an answer by the provider's path; every other name stays refused,
//     and a name a kill-switched list or rule names stays refused even when it is one of those.

// guardBypassState is the bypass of WayHop's own lookups while the guard's form refuses every name.
// The upstreams are read when a lookup needs them and kept for guardUpstreamsTTL: at boot the guard
// can engage before the WAN's DHCP lease names any, and a PPPoE reconnect can change them.
type guardBypassState struct {
	rec  *coreGuardRecord
	next atomic.Uint32

	mu     sync.Mutex
	ups    []string // host:port; nil when the last read found none
	readAt time.Time
	warned bool
}

// guardUpstreamsTTL is how long one read of dnsmasq's upstreams serves WayHop's lookups;
// guardUpstreamsRetry is the shorter wait after a read that found none.
const (
	guardUpstreamsTTL   = 30 * time.Second
	guardUpstreamsRetry = 5 * time.Second
)

// guardNow is the bypass's clock (tests move it).
var guardNow = time.Now

// upstreams is dnsmasq's upstreams as last read, read again when the copy is older than the TTL.
func (st *guardBypassState) upstreams() []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := guardNow()
	ttl := guardUpstreamsTTL
	if len(st.ups) == 0 {
		ttl = guardUpstreamsRetry
	}
	if st.readAt.IsZero() || now.Sub(st.readAt) >= ttl || now.Before(st.readAt) {
		st.ups, st.readAt = guardUpstreamAddrs(guardUpstreamsOf()), now
		switch {
		case len(st.ups) == 0 && !st.warned:
			st.warned = true
			log.Printf("core guard: every name is refused and dnsmasq's upstreams could not be read yet, so WayHop's own downloads cannot resolve names until they can (or sing-box runs again)")
		case len(st.ups) > 0 && st.warned:
			st.warned = false
			log.Printf("core guard: dnsmasq's upstreams read, WayHop's own lookups go to them")
		}
	}
	return st.ups
}

// guardUpstreamsOf reads dnsmasq's upstreams (OpenWrt), as written in its configuration.
var guardUpstreamsOf = func() []string { return nativedns.ForwarderUpstreams(dnsExecRunner) }

// guardRecoveryNamesOf reads the names the router's own recovery needs: its NTP servers and the hosts
// of its package feeds (opkg or apk).
var guardRecoveryNamesOf = func(ctx context.Context) []string {
	var text []string
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(cctx, "uci", "-q", "get", "system.ntp.server").Output(); err == nil {
		text = append(text, string(out))
	}
	files := []string{"/etc/opkg/distfeeds.conf", "/etc/opkg/customfeeds.conf", "/etc/apk/repositories"}
	if more, err := filepath.Glob("/etc/apk/repositories.d/*.list"); err == nil {
		files = append(files, more...)
	}
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil && len(b) < 1<<20 {
			text = append(text, string(b))
		}
	}
	return recoveryNames(text)
}

// recoveryNames extracts the host names from NTP server lists and package feed files: every field
// that is a URL gives its host, and every other field that is a name with a dot (an NTP server) is
// taken as it is. Addresses need no lookup and are left out, as are comments.
func recoveryNames(texts []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || seen[h] || !strings.Contains(h, ".") {
			return
		}
		if _, err := netip.ParseAddr(h); err == nil {
			return
		}
		if !pbr.ValidDnsmasqName(h) {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, text := range texts {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			for _, f := range strings.Fields(line) {
				f = strings.Trim(f, `'"`)
				switch {
				case strings.Contains(f, "://"):
					if u, err := url.Parse(f); err == nil {
						add(u.Hostname())
					}
				case strings.HasPrefix(f, "src/") || strings.HasPrefix(f, "@") || strings.Contains(f, "/"):
					// opkg's `src/gz name`, an apk tag: not a host
				default:
					add(f)
				}
			}
		}
	}
	return out
}

// guardUpstreamAddrs turns dnsmasq upstream entries (`addr`, `addr#port`, `addr@iface`,
// `addr#port@iface`) into host:port addresses WayHop can dial. An entry that is dnsmasq itself
// (loopback on port 53) or not an address is left out.
func guardUpstreamAddrs(entries []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if i := strings.IndexByte(e, '@'); i >= 0 {
			e = e[:i]
		}
		host, port := e, "53"
		if i := strings.IndexByte(e, '#'); i >= 0 {
			host, port = e[:i], e[i+1:]
		}
		addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil || port == "" {
			continue
		}
		if addr.IsLoopback() && port == "53" || addr.IsUnspecified() {
			continue
		}
		a := net.JoinHostPort(addr.String(), port)
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// guardRecoveryOptions are the exceptions the guard's form keeps answered when it refuses every name:
// OpenWrt only (KeeneticOS's own programs resolve through NDM, not this dnsmasq).
func (s *Server) guardRecoveryOptions(ctx context.Context) []string {
	if s.config().Demo || s.detectedPlatform() != platform.OpenWrt {
		return nil
	}
	return guardRecoveryNamesOf(ctx)
}

// guardBypassApplies reports whether g's form refuses every name on a router where WayHop's own
// lookups then bypass dnsmasq (OpenWrt).
func (s *Server) guardBypassApplies(plan *pbr.Plan) bool {
	return plan != nil && plan.RefuseAllNames && !s.config().Demo && s.detectedPlatform() == platform.OpenWrt
}

// setGuardBypass points WayHop's own lookups at dnsmasq's upstreams when g's form refuses every name
// (OpenWrt), and back at the router's resolver otherwise. The upstreams are read lazily
// (guardBypassState.upstreams). Caller holds applyMu.
func (s *Server) setGuardBypass(g *coreGuardRecord) {
	if g == nil || !s.guardBypassApplies(g.Form.Materialization.kernelPlan()) {
		s.guardBypass.Store(nil)
		return
	}
	s.guardBypass.Store(&guardBypassState{rec: g})
}

// routerResolverAddr is where a lookup WayHop makes goes: address itself, unless the guard's form
// refuses every name and address is the router's loopback resolver, which would refuse it too. The
// bypass holds only while that form is what the router runs (guardFormLive): during a Test over it,
// or with routing off, the lookup goes where resolv.conf says, through whatever the router runs.
func (s *Server) routerResolverAddr(address string) string {
	st := s.guardBypass.Load()
	if st == nil || st.rec != s.guardFormLive.Load() {
		return address
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "53" {
		return address
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil || !addr.IsLoopback() {
		return address
	}
	ups := st.upstreams()
	if len(ups) == 0 {
		return address // dnsmasq refuses it, as it refuses everyone
	}
	return ups[int(st.next.Add(1)-1)%len(ups)]
}

// routerResolverOwner is the daemon's server, whose guard routerResolverAddr consults for every
// lookup through the process's default resolver (InstallRouterResolver).
var routerResolverOwner atomic.Pointer[Server]

// InstallRouterResolver makes the process's default resolver ask the daemon's server where to send
// each lookup (dialLookup: routerResolverAddr, then lookupfallback.go). Called once at the very start of the daemon, before anything
// resolves a name; until UseRouterResolver names the server, lookups go where resolv.conf says.
func InstallRouterResolver() {
	if runtime.GOOS != "linux" {
		return // the routers; elsewhere the daemon is the local demo
	}
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if s := routerResolverOwner.Load(); s != nil {
			return s.dialLookup(ctx, network, address)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
}

// UseRouterResolver makes s the server the default resolver consults (InstallRouterResolver).
func (s *Server) UseRouterResolver() { routerResolverOwner.Store(s) }
