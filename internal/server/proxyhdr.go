package server

import (
	"net"
	"net/http"
	"strings"
)

// A reverse proxy on the router itself (Keenetic's KeenDNS, an nginx in Entware) connects to the
// panel from loopback. Keenetic's KeenDNS proxy is one: the forum reports upstreams seeing
// 127.0.0.1, with the client in X-Forwarded-For (firmware 2.09 on) and the scheme in
// X-Forwarded-Proto (3.06 on). Every visitor from the internet then had the privileges of a
// process on the router: first-run setup stayed open past its window, and all of them shared one
// sign-in lockout.

// proxyHeaders are the request headers a reverse proxy adds. A loopback request that carries any
// of them was forwarded, whoever sent it first.
var proxyHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Real-Ip", "X-Forwarded-Proto", "X-Forwarded-Host"}

// peerIP is the address the connection came from, or nil.
func peerIP(r *http.Request) net.IP {
	if r == nil {
		return nil
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return net.ParseIP(host)
	}
	return net.ParseIP(r.RemoteAddr)
}

// viaRouterProxy reports a request a proxy on this router forwarded: a loopback peer with a proxy header.
// A header from any other peer proves nothing and is not read.
func viaRouterProxy(r *http.Request) bool {
	peer := peerIP(r)
	if peer == nil || !peer.IsLoopback() {
		return false
	}
	for _, h := range proxyHeaders {
		if r.Header.Get(h) != "" {
			return true
		}
	}
	return false
}

// fromRouterItself reports a request made on the router: a loopback peer no proxy forwarded. It is
// what an SSH tunnel to the panel looks like, and it is trusted as much as the shell behind it.
func fromRouterItself(r *http.Request) bool {
	peer := peerIP(r)
	return peer != nil && peer.IsLoopback() && !viaRouterProxy(r)
}

// requestHTTPS reports a request whose browser used HTTPS: TLS on this connection, or a proxy on
// this router saying so in X-Forwarded-Proto (its first value, the hop nearest the browser).
func requestHTTPS(r *http.Request) bool {
	return r != nil && (r.TLS != nil || viaRouterProxy(r) && forwardedProto(r) == "https")
}

// forwardedProto is the first value of X-Forwarded-Proto.
func forwardedProto(r *http.Request) string {
	proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	return strings.ToLower(strings.TrimSpace(proto))
}

// forwardedClient is the client a proxy on this router named: the last address in X-Forwarded-For,
// which is the one the proxy appended (what a client wrote there itself comes before it). "" when
// the request was not proxied or names no address.
func forwardedClient(r *http.Request) string {
	if !viaRouterProxy(r) {
		return ""
	}
	values := r.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return ""
	}
	parts := strings.Split(values[len(values)-1], ",")
	last := strings.TrimSpace(parts[len(parts)-1])
	if h, _, err := net.SplitHostPort(last); err == nil {
		last = h
	}
	if ip := net.ParseIP(strings.Trim(last, "[]")); ip != nil {
		return ip.String()
	}
	return ""
}

// openPanelRows is the full check's warning about a panel that opens from the internet and asks nobody
// for a password. A save cannot make that state any more; a router that already has it keeps it, since
// the proxy in front may ask for a sign-in of its own. No row at all otherwise.
func (s *Server) openPanelRows() []healthRow {
	if s == nil || s.auth == nil || !s.config().TrustProxyHeaders || !s.openWithoutPassword() {
		return nil
	}
	return []healthRow{{ID: "panel_open", Label: "Panel access", Status: "warn",
		Summary: "the panel opens from the internet without a password",
		Detail:  "Access through a proxy on this router (KeenDNS) is on. Unless that proxy asks for a sign-in of its own, anyone who knows the address can control the router.",
		Fix:     "Set a password in Settings, Panel access, or switch the access through a proxy off there."}}
}

// routerProxyRefusal is what a visitor through a proxy on this router reads while that way in is off.
const routerProxyRefusal = "Access to WayHop through a proxy on this router (KeenDNS, an nginx) is switched off.\n" +
	"Open the panel from your local network and switch it on in Settings > Security:\n" +
	"\"Allow access through a proxy on this router (KeenDNS)\".\n"

// routerProxyGuard refuses every request a proxy on this router forwarded (viaRouterProxy) unless
// allowed() says that way in is on (config.TrustProxyHeaders). KeenDNS publishes the panel on the
// internet, so it is off until the operator turns it on from the local network. A request made on
// the router itself (an SSH tunnel) carries no proxy header and is not affected.
func routerProxyGuard(allowed func() bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if viaRouterProxy(r) && !allowed() {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, routerProxyRefusal, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
