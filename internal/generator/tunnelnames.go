package generator

import (
	"net/netip"
	"strings"

	"wayhop/internal/model"
)

// TunnelNamesTag is the DNS server that reads the addresses of named WireGuard servers from
// Options.NamesFile, which the daemon keeps.
const TunnelNamesTag = "wayhop-tunnels"

// wgNamesMinor is the first core that looks a WireGuard server's name up when the tunnel needs it, and again
// when the server is silent. The cores before it ask once, as they start: a name that is not found then ends
// the core, and every other connection with it, and a server that moves is called at its old address until a
// restart. Measured on 1.13.13 and 1.14.3.
const wgNamesMinor = 14

// wgNamesFromFile gives the WireGuard endpoints dialled by name a resolver that always has an answer. cfg is
// Generate's result, core override included: one that replaces the DNS servers would drop this one, and one
// that names an endpoint's resolver keeps it. An unknown core is taken for an older one.
func wgNamesFromFile(cfg map[string]any, opts Options) {
	if opts.NamesFile == "" || coreMinor(opts.CoreVersion) >= wgNamesMinor {
		return
	}
	named := false
	forEachObject(cfg["endpoints"], func(ep map[string]any) {
		if ep["domain_resolver"] == nil && len(WGServerNames(ep)) != 0 {
			ep["domain_resolver"] = map[string]any{"server": TunnelNamesTag}
			named = true
		}
	})
	if !named {
		return
	}
	dns, _ := cfg["dns"].(map[string]any)
	if dns == nil {
		// With no DNS of its own the core asks the router, and still does.
		dns = map[string]any{"servers": []map[string]any{{"type": "local", "tag": "local"}}, "final": "local"}
		cfg["dns"] = dns
		if route, _ := cfg["route"].(map[string]any); route != nil {
			route["default_domain_resolver"] = map[string]any{"server": "local"}
		}
	}
	hosts := map[string]any{"type": "hosts", "tag": TunnelNamesTag, "path": []string{opts.NamesFile}}
	switch l := dns["servers"].(type) {
	case []any: // the core override's
		dns["servers"] = append(l, hosts)
	case []map[string]any:
		dns["servers"] = append(l, hosts)
	default:
		dns["servers"] = []map[string]any{hosts}
	}
}

// WGServerNames are the names a sing-box WireGuard endpoint calls its servers by, in lower case; nil for
// any other endpoint and for one that has addresses only.
func WGServerNames(ep map[string]any) []string {
	if ep["type"] != "wireguard" {
		return nil
	}
	var out []string
	forEachObject(ep["peers"], func(p map[string]any) {
		h, _ := p["address"].(string)
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err != nil && model.PlausibleName(h, false) {
			out = append(out, h)
		}
	})
	return out
}
