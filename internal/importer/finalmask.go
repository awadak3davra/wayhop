package importer

import (
	"encoding/json"
	"fmt"
	"strings"

	"wayhop/internal/model"
)

// linkFinalMask reads a link's Xray finalmask (fm=, model.ParseFinalMask) into e. It used to be
// dropped without a word, so a link whose server undoes a mask imported as a connection that failed
// every handshake with nothing to say why. Now such a link is refused, naming the mask, and
// so is one whose fm Xray itself would refuse. The rest imports and keeps fm as it came, to be
// exported again; the Apply review names the masks that only the sending side applies, which
// sing-box leaves out.
func linkFinalMask(e *model.Endpoint, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fm, err := model.ParseFinalMask(raw)
	if err != nil {
		return fmt.Errorf("fm= (Xray finalmask) is %v", err)
	}
	if len(fm.Peer) > 0 {
		return fmt.Errorf("fm= (Xray finalmask) asks for the %s mask, which the server undoes and sing-box does not implement",
			strings.Join(fm.Peer, ", "))
	}
	e.Params[model.ParamFinalMask] = raw
	return nil
}

// hysteria2FinalMask takes a Hysteria2 link's salamander mask out of its fm= and makes it the
// endpoint's obfs, and returns the rest of fm for linkFinalMask. Xray carries Hysteria2's obfuscation
// as that mask (transport_finalmask.go: salamander, gecko with a packetSize), and v2rayN and older
// 3x-ui write it into fm= rather than obfs= (3x-ui moved it to obfs=/obfs-password= in 2026, its
// sub/service.go saying an fm= dump "breaks strict clients"). sing-box has both obfuscations on its
// hysteria2 outbound, so the link used to be refused for a mask it can carry. A link that names
// obfuscation both ways must name the same one: two would be applied in turn by Xray, and sing-box
// obfuscates once.
func hysteria2FinalMask(e *model.Endpoint, raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return raw, nil
	}
	raw, err := hysteria2FmObfs(e, raw)
	if err != nil || strings.TrimSpace(raw) == "" {
		return raw, err
	}
	s, rest, ok, err := model.TakeFinalMaskSalamander(raw)
	if err != nil {
		return "", fmt.Errorf("fm= (Xray finalmask) %v", err)
	}
	if !ok {
		return raw, nil
	}
	typ := "salamander"
	if s.Gecko() {
		typ = "gecko"
	}
	if have := asString(e.Params["obfs"]); have != "" {
		if !strings.EqualFold(have, typ) || asString(e.Params["obfs_password"]) != s.Password {
			return "", fmt.Errorf("obfs= and fm= (Xray finalmask) name different obfuscation; a Hysteria2 connection has one")
		}
	}
	e.Params["obfs"] = typ
	e.Params["obfs_password"] = s.Password
	delete(e.Params, "obfs_min_packet_size")
	delete(e.Params, "obfs_max_packet_size")
	if s.Gecko() {
		e.Params["obfs_min_packet_size"] = s.MinPacketSize
		e.Params["obfs_max_packet_size"] = s.MaxPacketSize
	}
	return rest, nil
}

// hysteria2FmObfs takes an "obfs" written at the top of a Hysteria2 link's fm= object out of it and
// makes it the endpoint's obfs, returning the rest ("" when nothing is left). Some panels put the
// link's own obfs settings there instead of Xray's tcp/udp mask lists, under the URI's names
// ("obfs": "salamander", "obfs-password") or as sing-box's outbound has them ("obfs": {"type",
// "password"}). Xray's finalmask has no such key, so it was ignored and the link imported without
// its obfuscation: a connection the server never answers. A type other than salamander, or one
// without a password, is refused, and a link naming another obfuscation in obfs= too is refused as
// in hysteria2FinalMask.
func hysteria2FmObfs(e *model.Endpoint, raw string) (string, error) {
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &top) != nil {
		return raw, nil // not an object: ParseFinalMask says why
	}
	o, ok := top["obfs"]
	if !ok {
		return raw, nil
	}
	var typ, pw string
	var obj struct {
		Type     string `json:"type"`
		Password string `json:"password"`
	}
	if json.Unmarshal(o, &typ) != nil {
		if json.Unmarshal(o, &obj) != nil {
			return "", fmt.Errorf(`fm= "obfs" is neither a name nor {"type", "password"}`)
		}
		typ, pw = obj.Type, obj.Password
	} else if p, ok := top["obfs-password"]; ok && json.Unmarshal(p, &pw) != nil {
		return "", fmt.Errorf(`fm= "obfs-password" is not a string`)
	}
	typ = strings.ToLower(strings.TrimSpace(typ))
	if typ != "salamander" {
		return "", fmt.Errorf("fm= names the %q obfuscation, which a Hysteria2 link carries as salamander only", typ)
	}
	if pw == "" {
		return "", fmt.Errorf("fm= names salamander obfuscation without its password")
	}
	if have := asString(e.Params["obfs"]); have != "" &&
		(!strings.EqualFold(have, typ) || asString(e.Params["obfs_password"]) != pw) {
		return "", fmt.Errorf("obfs= and fm= name different obfuscation; a Hysteria2 connection has one")
	}
	e.Params["obfs"], e.Params["obfs_password"] = typ, pw
	delete(top, "obfs")
	delete(top, "obfs-password")
	if len(top) == 0 {
		return "", nil
	}
	rest, err := json.Marshal(top)
	if err != nil {
		return "", fmt.Errorf("fm=: %w", err)
	}
	return string(rest), nil
}

// linkQueryValue reads key from a share link's raw query as v2rayN reads it (Utils.ParseQueryString,
// 7.25.6): pairs split on '&' alone, a pair without '=' skipped, the key cut from the value at the
// first '=', both percent-decoded leniently (Uri.UnescapeDataString: '+' stays '+', and an escape that
// is not %XX stays as written), keys matched without regard to case, the first pair for a key kept.
// fm= is read this way because url.Values drops a pair holding a raw ';' or a bad escape, matches
// keys exactly and reads '+' as a space: a mask v2rayN applies could import without a word, or come
// back changed when the link was shared again.
func linkQueryValue(rawQuery, key string) string {
	for _, part := range strings.Split(rawQuery, "&") {
		k, v, ok := strings.Cut(part, "=")
		if ok && strings.EqualFold(lenientUnescape(k), key) {
			return lenientUnescape(v)
		}
	}
	return ""
}

// lenientUnescape decodes every %XX in s and leaves the rest, a '+' or a '%' not followed by two hex
// digits included, as written.
func lenientUnescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	hexval := func(c byte) (byte, bool) {
		switch {
		case '0' <= c && c <= '9':
			return c - '0', true
		case 'a' <= c && c <= 'f':
			return c - 'a' + 10, true
		case 'A' <= c && c <= 'F':
			return c - 'A' + 10, true
		}
		return 0, false
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexval(s[i+1])
			lo, ok2 := hexval(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// vmessFinalMask returns a VMess JSON's "fm" as finalmask JSON: 3x-ui writes it as a string; an
// object is taken as written out.
func vmessFinalMask(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case map[string]any:
		if b, err := json.Marshal(t); err == nil {
			return string(b)
		}
	}
	// Anything else is no finalmask, and ParseFinalMask says so.
	return asString(v)
}
