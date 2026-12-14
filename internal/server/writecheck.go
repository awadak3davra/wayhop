package server

import (
	"fmt"
	"net"
	"strings"

	"wayhop/internal/generator"
	"wayhop/internal/model"
)

// wgFieldProblem refuses, for a WireGuard or AmneziaWG connection, a key, local address or MTU that
// this save adds or changes and that the generator ("Check config") or the engine would refuse: a
// key that is not base64 of 32 bytes, an address that is neither an IP nor a prefix, an MTU out of
// range. A connection stored with such a value before keeps saving while the value is unchanged.
func wgFieldProblem(stored *model.Endpoint, e model.Endpoint) string {
	if e.Protocol != model.ProtoWireGuard && e.Protocol != model.ProtoAmneziaWG {
		return ""
	}
	var prev map[string]any
	if stored != nil {
		prev = stored.Params
	}
	changed := func(k string) bool {
		if stored == nil {
			return true
		}
		return fmt.Sprint(e.Params[k]) != fmt.Sprint(prev[k])
	}
	for _, f := range []struct{ key, label string }{
		{"private_key", "Private key"},
		{"peer_public_key", "Peer public key"},
		{"pre_shared_key", "Pre-shared key"},
	} {
		v, _ := e.Params[f.key].(string)
		if v == "" || !changed(f.key) {
			continue
		}
		if !generator.ValidWGKey(v) {
			return fmt.Sprintf("%s is not a WireGuard key: it must be 44 characters of base64 (32 bytes), as wg genkey prints it.", f.label)
		}
	}
	if changed("local_address") {
		for _, a := range localAddresses(e.Params["local_address"]) {
			if _, _, err := net.ParseCIDR(a); err == nil {
				continue
			}
			if net.ParseIP(a) != nil {
				continue
			}
			return fmt.Sprintf("Local address %q is not an IP address or prefix. Use a form such as 10.0.0.2/32 or fd00::2/128, several separated by commas.", a)
		}
	}
	if e.MTU != 0 && (stored == nil || stored.MTU != e.MTU) && (e.MTU < model.MinLinkMTU || e.MTU > model.MaxLinkMTU) {
		return fmt.Sprintf("MTU %d is out of range: use a value from %d to %d, or leave it blank for the default.", e.MTU, model.MinLinkMTU, model.MaxLinkMTU)
	}
	return ""
}

// localAddresses flattens a local_address param (a string of comma-separated addresses, or a list of
// such strings) into its trimmed, non-empty entries.
func localAddresses(v any) []string {
	var raw []string
	switch t := v.(type) {
	case string:
		raw = []string{t}
	case []string:
		raw = t
	case []any:
		for _, x := range t {
			raw = append(raw, fmt.Sprint(x))
		}
	}
	var out []string
	for _, r := range raw {
		for _, a := range strings.Split(r, ",") {
			if a = strings.TrimSpace(a); a != "" {
				out = append(out, a)
			}
		}
	}
	return out
}
