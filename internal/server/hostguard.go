package server

import (
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Host allow-list decision for the DNS-rebinding guard.
//
// Threat model: the panel is unauthenticated and binds all interfaces. After a DNS rebind the
// attacker's page and the panel share an origin, so Origin==Host and the same-origin guard passes.
// Only pinning Host to names this router actually answers to stops it.
//
// The decision NEVER resolves the Host. Resolving it and accepting "it points at a local IP" is the
// rebinding attack restated as a rule.

// hostDecider answers whether a request Host may be served.
type hostDecider struct {
	configured func() []string // operator's allowed_hosts
	anyHost    func() bool     // explicit compatibility opt-out
	// tlsOnly is names allowed over TLS only: the panel certificate's (allowConn). nil: none.
	tlsOnly func() []string
	// refused answers a person whose page was refused (hostrefused.go), false for everything else. nil: nobody.
	refused func(http.ResponseWriter, *http.Request) bool

	mu       sync.Mutex
	local    map[string]struct{} // literal IPs currently on this machine
	names    map[string]struct{} // locally-derived names (hostname, localhost)
	loadedAt time.Time
}

var (
	// Interface addresses change (DHCP lease, a tunnel coming up), so the snapshot expires.
	localAddrTTL = 5 * time.Second
	// A miss refreshes before denying, so a just-assigned address is not refused for a whole TTL.
	// Rate-limited: without it, unknown Hosts would drive an interface enumeration per request, which
	// is a cheap way to make the guard expensive. Variables so a test can exercise the refresh path
	// without sleeping through the real interval.
	localAddrMissRefresh = time.Second
)

func newHostDecider(configured func() []string, anyHost func() bool) *hostDecider {
	return &hostDecider{configured: configured, anyHost: anyHost}
}

// allow reports whether host (a raw Host header) may be served.
func (d *hostDecider) allow(host string) bool {
	if d.anyHost != nil && d.anyHost() {
		return true
	}
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	if d.matches(d.configured(), h) {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() {
			return true
		}
		return d.isLocalAddr(h)
	}
	return d.isLocalName(h)
}

// allowConn is allow for a request that came over TLS (tls) or plain HTTP. The panel certificate's
// own names (tlsOnly) are let in over TLS only: whoever controls their public DNS (the DuckDNS
// account, the name service's zone) could otherwise rebind them to the router over plain HTTP with no
// certificate at all, so with no trace in the CT logs. Over TLS the browser holds them to a
// certificate for the name.
func (d *hostDecider) allowConn(host string, tls bool) bool {
	if d.allow(host) {
		return true
	}
	if !tls || d.tlsOnly == nil {
		return false
	}
	h := normalizeHost(host)
	return h != "" && d.matches(d.tlsOnly(), h)
}

// matches reports whether h is one of names, or spells one of this router's own private addresses
// under a wildcard entry ("*.<label>.<zone>", the name service's certificate): never any name under
// the zone an attacker could make.
func (d *hostDecider) matches(names []string, h string) bool {
	for _, c := range names {
		n := normalizeHost(c)
		if n != "" && n == h {
			return true
		}
		if zone, ok := strings.CutPrefix(n, "*."); ok && zone != "" && d.isDashedLocal(h, zone) {
			return true
		}
	}
	return false
}

// isDashedLocal reports whether h is "<a>-<b>-<c>-<d>.<zone>" for a private IPv4 address currently
// assigned to an interface.
func (d *hostDecider) isDashedLocal(h, zone string) bool {
	first, ok := strings.CutSuffix(h, "."+zone)
	if !ok || first == "" || strings.Contains(first, ".") {
		return false
	}
	ip := net.ParseIP(strings.ReplaceAll(first, "-", ".")).To4()
	if ip == nil || !ip.IsPrivate() || strings.ReplaceAll(ip.String(), ".", "-") != first {
		return false
	}
	return d.isLocalAddr(ip.String())
}

// isLocalAddr reports whether h is an IP literal currently assigned to an interface.
func (d *hostDecider) isLocalAddr(h string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.refreshLocked(false)
	if _, ok := d.local[h]; ok {
		return true
	}
	if time.Since(d.loadedAt) >= localAddrMissRefresh {
		d.refreshLocked(true)
		_, ok := d.local[h]
		return ok
	}
	return false
}

func (d *hostDecider) isLocalName(h string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.refreshLocked(false)
	_, ok := d.names[h]
	return ok
}

// refreshLocked reloads the local snapshot when it is stale (or when force is set).
func (d *hostDecider) refreshLocked(force bool) {
	if !force && d.local != nil && time.Since(d.loadedAt) < localAddrTTL {
		return
	}
	addrs := localAddrs()
	names := map[string]struct{}{"localhost": {}}
	if hn, err := os.Hostname(); err == nil {
		// The hostname is read from the OS, never from the request, so it cannot be attacker-chosen.
		if n := normalizeHost(hn); n != "" {
			names[n] = struct{}{}
			// Routers publish the same name under the LAN search domains; both are locally derived.
			names[n+".lan"] = struct{}{}
			names[n+".local"] = struct{}{}
		}
	}
	d.local, d.names, d.loadedAt = addrs, names, time.Now()
}

// localNets is the networks this router is attached to, read when asked: each interface address with
// its mask. A variable for the same reason as localAddrs.
var localNets = func() []*net.IPNet {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	return attachedNets(addrs)
}

// attachedNets is the networks among addrs that have neighbours on them. A host mask has none (the
// address itself is in localAddrs). A mask shorter than /8 (IPv4) or /16 (IPv6) is a misconfiguration
// or an overlay's whole address space, not a network of neighbours: counting it would name most of
// the internet.
func attachedNets(addrs []net.Addr) []*net.IPNet {
	var out []*net.IPNet
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP == nil {
			continue
		}
		ones, bits := n.Mask.Size()
		if bits == 0 || ones == bits || bits == 32 && ones < 8 || bits == 128 && ones < 16 {
			continue
		}
		if base := n.IP.Mask(n.Mask); base != nil {
			out = append(out, &net.IPNet{IP: base, Mask: n.Mask})
		}
	}
	return out
}

// localAddrs is a variable so tests can supply a fixed set instead of the host's real interfaces,
// which differ per machine and would make the matrix below untestable.
var localAddrs = func() map[string]struct{} {
	out := map[string]struct{}{}
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range ifaces {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		// Zone-qualified link-local (fe80::1%eth0) is stored unqualified: a Host header carries no zone.
		out[normalizeHost(ip.String())] = struct{}{}
	}
	return out
}
