package generator

import (
	"net"
	"strings"
)

// ResolverLoop reports a core that can never look up its own servers' names: the resolver named in
// route.default_domain_resolver is itself reached only through connections dialled by a name that this
// same resolver has to look up. Generate avoids it where it can (tunnelNamesResolver); it is left with a
// resolver set by hand in the core override, and where the profile has no encrypted server to ask
// directly. A group is stuck only when every member is. cfg is Generate's result, override included.
func ResolverLoop(cfg map[string]any) (resolver, through string, loop bool) {
	route, _ := cfg["route"].(map[string]any)
	dns, _ := cfg["dns"].(map[string]any)
	def := domainResolverTag(route["default_domain_resolver"])
	if def == "" || dns == nil {
		return "", "", false
	}
	byTag := func(lists ...any) map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, l := range lists {
			forEachObject(l, func(m map[string]any) {
				if t, _ := m["tag"].(string); t != "" {
					out[t] = m
				}
			})
		}
		return out
	}
	servers, outs := byTag(dns["servers"]), byTag(cfg["outbounds"], cfg["endpoints"])
	asking := map[string]bool{}
	var stuck func(server string) bool
	var unreachable func(out string, depth int) bool
	unreachable = func(out string, depth int) bool {
		o := outs[out]
		if o == nil || depth > 16 {
			return false
		}
		if members := anyStrings(o["outbounds"]); len(members) > 0 {
			for _, m := range members {
				if !unreachable(m, depth+1) {
					return false
				}
			}
			return true
		}
		if d, _ := o["detour"].(string); d != "" {
			return unreachable(d, depth+1) // the name is handed to the next hop
		}
		if !dialledByName(o) {
			return false
		}
		r := domainResolverTag(o["domain_resolver"])
		if r == "" {
			r = def
		}
		return stuck(r)
	}
	stuck = func(server string) bool {
		if asking[server] {
			return true
		}
		s := servers[server]
		if s == nil {
			return false
		}
		asking[server] = true
		defer delete(asking, server)
		if d, _ := s["detour"].(string); d != "" && unreachable(d, 0) {
			return true
		}
		r := domainResolverTag(s["domain_resolver"])
		return r != "" && dialledByName(s) && stuck(r)
	}
	if !stuck(def) {
		return "", "", false
	}
	through, _ = servers[def]["detour"].(string)
	return def, through, true
}

// domainResolverTag is the server a domain_resolver field names, in either of its two forms.
func domainResolverTag(v any) string {
	if m, ok := v.(map[string]any); ok {
		v = m["server"]
	}
	tag, _ := v.(string)
	return tag
}

// dialledByName reports an outbound, a WireGuard endpoint or a DNS server whose address is a host name.
func dialledByName(o map[string]any) bool {
	isName := func(v any) bool {
		h, _ := v.(string)
		return h != "" && net.ParseIP(strings.Trim(h, "[]")) == nil
	}
	named := isName(o["server"])
	forEachObject(o["peers"], func(p map[string]any) { named = named || isName(p["address"]) })
	return named
}

// anyStrings is a list of strings as Generate builds it or as the override's JSON decodes it.
func anyStrings(v any) []string {
	switch l := v.(type) {
	case []string:
		return l
	case []any:
		var out []string
		for _, e := range l {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
