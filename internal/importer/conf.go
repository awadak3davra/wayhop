package importer

import (
	"errors"
	"fmt"
	"strings"

	"wayhop/internal/awg"
	"wayhop/internal/model"
)

// awgKeys are the AmneziaWG obfuscation parameters whose presence in an [Interface]
// section is how we tell AmneziaWG from plain WireGuard. Jc/Jmin/Jmax/S1/S2/H1-H4
// are 1.x; S3/S4 are 2.0. H1-H4 may be a single value (1.x) or a "min-max" range
// (2.0) — a range is kept as a string. awgKeysHex are the 2.0 I1-I5 hex "magic"
// packets, always stored as strings.
var awgKeys = []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4"}
var awgKeysHex = []string{"i1", "i2", "i3", "i4", "i5"}

// awgKeys3 are the AmneziaWG 3.x [Interface] keys (amneziawg-tools src/config.c at v3.1.20260812),
// with the Params name each is stored under - the name UAPI uses for it too. Until they were read
// here a 3.x .conf imported without them, and upstream requires every parameter except Jc/Jmin/Jmax
// to match the server's: a tunnel without the server's header protection key or trailer setting does
// not come up. Values are kept as written; the plugin validates them for the path that runs them.
var awgKeys3 = []struct{ conf, param string }{
	{"headerprotectionkey", "header_protection_key"},
	{"contentpaddingaddition", "content_padding_addition"},
	{"rekeyaftertime", "rekey_after_time"},
	{"rekeytimeout", "rekey_timeout"},
	{"rejectaftertime", "reject_after_time"},
	{"keepalivetimeout", "keepalive_timeout"},
	{"maxhandshakeattempts", "max_handshake_attempts"},
}

// awgBools3 are the 3.1 switches, parsed now because a boolean has no "as written" form to keep. A
// value the tools would refuse fails the import, as it fails `awg setconf`.
var awgBools3 = []struct{ conf, param, name string }{
	{"randomtrailers", "random_trailers", "RandomTrailers"},
	{"disablecookies", "disable_cookies", "DisableCookies"},
}

// applyAWGParams copies the AmneziaWG parameters present in kv (keys lowercased, as an [Interface]
// section or a normalizedQuery holds them) into e.Params and reports whether there were any - the
// presence of any of them is what makes a peer AmneziaWG rather than plain WireGuard. A 3.1 switch
// the tools would refuse is an error, as it is for `awg setconf`.
func applyAWGParams(e *model.Endpoint, kv map[string]string) (bool, error) {
	isAWG := false
	for _, k := range awgKeys {
		if v, ok := kv[k]; ok {
			isAWG = true
			// H1-H4 are 32-bit magic values that routinely exceed 2^31; atoiDefault
			// (strconv.Atoi) OVERFLOWS on a 32-bit build (mipsle/mips OpenWrt) and
			// returns 0, zeroing the header so the AWG handshake fails. Keep them as
			// strings (numStr emits them verbatim, no parse) — a "min-max" range (2.0)
			// is already a string. Jc/Jmin/Jmax/S1-S4 are small, so they stay ints.
			if strings.HasPrefix(k, "h") || strings.ContainsRune(v, '-') {
				e.Params[k] = v
			} else {
				e.Params[k] = atoiDefault(v, 0)
			}
		}
	}
	for _, k := range awgKeysHex {
		if v, ok := kv[k]; ok {
			e.Params[k] = v // I1-I5 hex magic (2.0); on their own they do not make a peer AWG
		}
	}
	for _, k := range awgKeys3 {
		if v, ok := kv[k.conf]; ok {
			isAWG = true
			e.Params[k.param] = v
		}
	}
	for _, k := range awgBools3 {
		if v, ok := kv[k.conf]; ok {
			isAWG = true
			b, err := awg.ParseBool(v)
			if err != nil {
				return false, fmt.Errorf("%s: %v", k.name, err)
			}
			e.Params[k.param] = b
		}
	}
	if !isAWG {
		// Plain WireGuard: undo any I1-I5 copied above, which only mean something to AmneziaWG.
		for _, k := range awgKeysHex {
			delete(e.Params, k)
		}
	}
	return isAWG, nil
}

// What a WireGuard or AmneziaWG .conf can express (sourceFields): its keys, peers, addresses, reserved
// bytes and AmneziaWG parameters, and its keepalive and MTU as params. The form's keepalive and MTU
// are the top-level knobs, which stay.
var confFields = sourceFields{params: append([]string{"private_key", "peer_public_key", "pre_shared_key",
	"persistent_keepalive", "peers", "local_address", "reserved", "mtu"}, awgParamKeys()...)}

// parseConf parses a WireGuard / AmneziaWG .conf (INI) into an endpoint.
func parseConf(text string) (*model.Endpoint, error) {
	iface := map[string]string{}
	// A .conf may carry MULTIPLE [Peer] sections (e.g. a wg-quick mesh config).
	// Each [Peer] block starts a fresh map and is appended to peers; collapsing
	// them to one map silently dropped every peer but the last. peer always points
	// at the current block so the per-key cases below stay unchanged.
	var peers []map[string]string
	var peer map[string]string
	cur := ""
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") {
			continue
		}
		switch strings.ToLower(ln) {
		case "[interface]":
			cur = "interface"
			continue
		case "[peer]":
			cur = "peer"
			peer = map[string]string{}
			peers = append(peers, peer)
			continue
		}
		eq := strings.IndexByte(ln, '=')
		if eq < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(ln[:eq]))
		val := strings.TrimSpace(ln[eq+1:])
		switch cur {
		case "interface":
			// Address is a REPEATABLE wg-quick key — a dual-stack .conf lists the v4
			// and v6 addresses on separate lines. Accumulate them (comma-join, so the
			// splitCSV below keeps all) instead of overwriting, which silently dropped
			// every address but the last. Other [Interface] keys aren't repeated.
			if key == "address" && iface[key] != "" {
				iface[key] += "," + val
			} else {
				iface[key] = val
			}
		case "peer":
			if peer != nil {
				peer[key] = val
			}
		}
	}

	if len(peers) == 0 {
		return nil, errors.New("conf: missing [Peer] Endpoint")
	}
	// The FIRST peer drives the endpoint's primary Server/Port and the single-peer
	// Params keys (backward-compat: existing single-peer readers/tests are unchanged).
	first := peers[0]
	host, port := splitHostPort(first["endpoint"])
	if host == "" {
		return nil, errors.New("conf: missing [Peer] Endpoint")
	}
	if port == 0 {
		port = 51820
	}

	e := &model.Endpoint{
		Server: host,
		Port:   port,
		Params: map[string]any{
			"private_key":     iface["privatekey"],
			"peer_public_key": first["publickey"],
		},
	}
	if psk := first["presharedkey"]; psk != "" {
		e.Params["pre_shared_key"] = psk
	}
	// PersistentKeepalive keeps the NAT/firewall UDP mapping alive on an idle
	// tunnel; dropping it lets the mapping expire so the link silently dies until
	// new traffic forces a re-handshake. The user's awg0/awg1 set it.
	if ka := keepaliveSeconds(first["persistentkeepalive"]); ka > 0 {
		e.Params["persistent_keepalive"] = ka
	}
	// Accumulate EVERY [Peer] as a structured list so the generator can emit all of
	// them (a multi-peer mesh .conf otherwise collapsed to the last peer). Only keys
	// present per peer are stored; single-peer configs still go through the legacy
	// Params keys above (set from first), so existing readers are unaffected.
	peerList := make([]map[string]any, 0, len(peers))
	for _, p := range peers {
		ph, pp := splitHostPort(p["endpoint"])
		entry := map[string]any{}
		if ph != "" {
			entry["server"] = ph
			if pp == 0 {
				pp = 51820
			}
			entry["port"] = pp
		}
		if pk := p["publickey"]; pk != "" {
			entry["public_key"] = pk
		}
		if psk := p["presharedkey"]; psk != "" {
			entry["pre_shared_key"] = psk
		}
		if aips := splitCSV(p["allowedips"]); len(aips) > 0 {
			entry["allowed_ips"] = aips
		}
		if ka := keepaliveSeconds(p["persistentkeepalive"]); ka > 0 {
			entry["persistent_keepalive"] = ka
		}
		peerList = append(peerList, entry)
	}
	e.Params["peers"] = peerList
	if addr := iface["address"]; addr != "" {
		e.Params["local_address"] = splitCSV(addr)
	}
	// WARP's "reserved" client-id bytes (a WARP .conf carries them as a non-standard
	// [Interface] line); only sing-box's plain-WireGuard path uses them, so they are
	// inert for an AmneziaWG .conf but harmless to carry.
	if r := parseReserved(iface["reserved"]); r != nil {
		e.Params["reserved"] = r
	}
	// MTU is an ip-layer [Interface] field that BOTH WG paths need: plain WireGuard
	// emits it on the sing-box endpoint, AmneziaWG applies it on plugin bring-up (it
	// isn't understood by `awg setconf`). Dropping it falls the tunnel back to the
	// kernel default, so large packets fragment/blackhole — e.g. WARP needs MTU 1280.
	if v, ok := iface["mtu"]; ok {
		// Bound to the same sane WG range the share-link path uses (importer.go): sing-box's
		// endpoint mtu is a uint32, so an out-of-range value (a typo/hostile MTU=5000000000)
		// overflows at config decode and FATALs the whole shared singbox.json. parseConf stores
		// into Params (not the typed e.MTU field), so model.Validate — which only inspects e.MTU —
		// never catches it, meaning an out-of-range MTU is durably persisted and bricks every
		// Apply. Bounding here also makes 64-bit and 32-bit (mipsle) builds agree (strconv.Atoi
		// overflows differently per arch).
		if n := atoiDefault(v, 0); n >= 576 && n <= 65535 {
			e.Params["mtu"] = n
		}
	}
	// NB: we deliberately do NOT invent an MTU when the .conf omits one — the model stays
	// faithful to the config and the safe default is applied at the consumer (awgUp for the
	// AmneziaWG kernel iface, see plugin.awgMTU). TestParseConf_AWG_MTU enforces this.

	isAWG, err := applyAWGParams(e, iface)
	if err != nil {
		return nil, fmt.Errorf("conf: %w", err)
	}
	if isAWG {
		e.Protocol = model.ProtoAmneziaWG
		e.Engine = model.EngineAmneziaWG
		e.Name = "AmneziaWG " + host
	} else {
		e.Protocol = model.ProtoWireGuard
		e.Engine = model.EngineSingBox
		e.Name = "WireGuard " + host
	}
	return e, nil
}
