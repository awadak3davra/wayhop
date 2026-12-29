package server

import (
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"

	"wayhop/internal/awg"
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
	if e.Protocol == model.ProtoAmneziaWG {
		if msg := awgParamProblem(e.Params, changed); msg != "" {
			return msg
		}
	}
	if e.MTU != 0 && (stored == nil || stored.MTU != e.MTU) && (e.MTU < model.MinLinkMTU || e.MTU > model.MaxLinkMTU) {
		return fmt.Sprintf("MTU %d is out of range: use a value from %d to %d, or leave it blank for the default.", e.MTU, model.MinLinkMTU, model.MaxLinkMTU)
	}
	return ""
}

// importProblem names what keeps a connection that arrives with others (a file, a subscription) from
// running, "" when nothing does: such a one is stored switched off, as switched on it would hold back
// every Apply of the router.
func importProblem(e *model.Endpoint) string {
	if p := model.EndpointParamProblem(e); p != "" {
		return p
	}
	return wgFieldProblem(nil, *e)
}

// realityKeyProblem refuses a connection set to TLS "reality" whose public key is missing or not
// base64 of 32 bytes. The generator renders Reality only for a valid key and falls back to plain
// TLS otherwise, so such a connection was saved and then spoke TLS to a Reality server, failing
// with nothing saying why. One stored that way before keeps saving while its TLS is unchanged.
func realityKeyProblem(stored *model.Endpoint, e model.Endpoint) string {
	if e.TLS == nil || e.TLS.Type != "reality" || generator.ValidRealityPubKey(strings.TrimSpace(e.TLS.PublicKey)) {
		return ""
	}
	if stored != nil && stored.TLS != nil && stored.TLS.Type == "reality" && stored.TLS.PublicKey == e.TLS.PublicKey {
		return ""
	}
	if strings.TrimSpace(e.TLS.PublicKey) == "" {
		return "the Reality public key is missing: enter the one your provider gave (base64, 43-44 characters)."
	}
	return "the Reality public key is not a valid key: it must be base64 of 32 bytes (43-44 characters)."
}

// awgParamProblem refuses, at save, the AmneziaWG junk/padding/header values that bring-up refuses
// (plugin.awgUAPI) or that break the tunnel: saved from the manual form, Jc 200, Jmin 900 above
// Jmax 100 and H1 "abc" were stored without a word and failed only when the tunnel came up. The
// bounds are bring-up's: Jc up to 128, Jmin/Jmax one datagram, S1-S4 16-bit, H1-H4 a 32-bit number
// or lo-hi range. Only values this save adds or changes are checked, so a stored config keeps saving.
func awgParamProblem(p map[string]any, changed func(string) bool) string {
	str := func(v any) string {
		switch t := v.(type) {
		case nil:
			return ""
		case float64:
			return strconv.FormatFloat(t, 'f', -1, 64)
		case string:
			return strings.TrimSpace(t)
		default:
			return strings.TrimSpace(fmt.Sprint(t))
		}
	}
	num := func(k, name string, max uint64) (uint64, string) {
		s := str(p[k])
		if s == "" {
			return 0, ""
		}
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil || v > max {
			return 0, fmt.Sprintf("%s is %q; it takes a whole number from 0 to %d.", name, s, max)
		}
		return v, ""
	}
	junk := changed("jc") || changed("jmin") || changed("jmax")
	jc, msg := num("jc", "Jc", 128)
	if msg != "" && junk {
		return msg
	}
	jmin, msg := num("jmin", "Jmin", awg.MaxDatagram)
	if msg != "" && junk {
		return msg
	}
	jmax, msg := num("jmax", "Jmax", awg.MaxDatagram)
	if msg != "" && junk {
		return msg
	}
	if junk && jc > 0 && jmin > jmax {
		return fmt.Sprintf("Jmin %d is above Jmax %d: the smallest junk packet cannot be larger than the largest.", jmin, jmax)
	}
	for i := 1; i <= 4; i++ {
		k := fmt.Sprintf("s%d", i)
		if _, msg := num(k, fmt.Sprintf("S%d", i), math.MaxUint16); msg != "" && changed(k) {
			return msg
		}
		k = fmt.Sprintf("h%d", i)
		if s := str(p[k]); s != "" && changed(k) {
			if _, _, err := awg.ParseRange(s, math.MaxUint32); err != nil {
				return fmt.Sprintf("H%d: %v; it takes a number or a lo-hi range up to %d.", i, err, uint64(math.MaxUint32))
			}
		}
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
