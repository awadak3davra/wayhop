package generator

import (
	"strings"

	"wayhop/internal/model"
)

// Block QUIC (Options.BlockQUIC, config.BlockQUIC; public issue #1). On a router whose TCP reaches
// the tunnel through the redirect and whose UDP goes through the TUN, QUIC through the tunnel can be
// slow or broken while TCP works; rejecting UDP to port 443 makes browsers and apps fall back to TCP
// at once. Only what the core sends through a tunnel is rejected: traffic it routes direct (a direct
// list, the endpoint bypass, a direct default) keeps its QUIC. So each rule that routes to a tunnel
// gets a reject in front of it that matches the same connections AND udp/443, and a tunnel default
// gets a udp/443 reject after every rule, where only what falls through to it reaches.

// QUICRejectRule is the route rule that rejects QUIC: UDP to port 443. reject (sing-box 1.11+, every
// core WayHop targets) answers with ICMP port unreachable, which a QUIC client reads as "no QUIC here"
// and falls back on without waiting out a timeout.
func QUICRejectRule() map[string]any {
	return map[string]any{"network": "udp", "port": []int{443}, "action": "reject"}
}

// routeOptionKeys are a rule's action and route options, which a matcher copied into a logical rule
// must not carry.
var routeOptionKeys = []string{"action", "outbound", "tls_fragment", "tls_record_fragment"}

// tunnelOutbound reports an outbound tag that leads to a tunnel: anything but direct, block and the
// router's own access policies (KeeneticOS decides where those go, not WayHop).
func tunnelOutbound(tag string) bool {
	return tag != "" && tag != model.OutboundDirect && !isBlock(tag) && !strings.HasPrefix(tag, model.NDMPolicyPrefix)
}

// withQUICRejects returns rules with the QUIC rejects added. rules[:start] are WayHop's guard rules
// (probe users, DNS hijack, sniff, the endpoint bypass), which stay first and untouched. final is
// the route's final outbound; blockDefault means the last rule already rejects everything.
func withQUICRejects(rules []map[string]any, start int, final string, blockDefault bool) []map[string]any {
	out := make([]map[string]any, 0, len(rules)+4)
	out = append(out, rules[:start]...)
	for _, r := range rules[start:] {
		if r["action"] == "route" && tunnelOutbound(asStr(r["outbound"])) && rulesUDP(r) {
			m := make(map[string]any, len(r))
			for k, v := range r {
				m[k] = v
			}
			for _, k := range routeOptionKeys {
				delete(m, k)
			}
			q := QUICRejectRule()
			delete(q, "action")
			out = append(out, map[string]any{"type": "logical", "mode": "and", "rules": []map[string]any{m, q}, "action": "reject"})
		}
		out = append(out, r)
	}
	if !blockDefault && tunnelOutbound(final) {
		out = append(out, QUICRejectRule())
	}
	return out
}

// rulesUDP reports whether a rule can match UDP: one restricted to TCP never sees QUIC.
func rulesUDP(r map[string]any) bool {
	switch n := r["network"].(type) {
	case string:
		return n != "tcp"
	case []string:
		for _, v := range n {
			if v == "udp" {
				return true
			}
		}
		return false
	}
	return true
}

func asStr(v any) string {
	s, _ := v.(string)
	return s
}
