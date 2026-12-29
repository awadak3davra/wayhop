package model

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"wayhop/internal/util"
)

// CanonicalizeNames writes a server and a TLS server name in Cyrillic, or another script, as DNS and TLS
// carry them (util.DNSName): sing-box and the router's own checks look a name up as it is written.
func (e *Endpoint) CanonicalizeNames() {
	if !util.ASCII(e.Server) {
		e.Server = util.DNSName(e.Server)
	}
	if e.TLS != nil && !util.ASCII(e.TLS.SNI) {
		t := *e.TLS
		t.SNI = util.DNSName(t.SNI)
		e.TLS = &t
	}
}

// transportProblem reports a stream transport the core refuses at load, and with it the config every
// connection shares. A subscription in sing-box's own format names it freely: a fork's "kcp", "tcp".
func transportProblem(e *Endpoint) string {
	switch e.Protocol {
	case ProtoVLESS, ProtoVMess, ProtoTrojan:
	default:
		return "" // the generator writes no transport for the others
	}
	if e.Transport == nil {
		return ""
	}
	name := e.Transport.Type
	switch {
	case name == "ws", name == "grpc", name == "http", name == "httpupgrade", name == "",
		strings.EqualFold(name, TransportXHTTP): // written for the one core that has it
		return ""
	case name == "quic" && e.TLS != nil && e.TLS.Enabled:
		return ""
	case name == "quic":
		name = "quic without TLS"
	}
	return fmt.Sprintf("sing-box cannot run the transport %q; it has ws, grpc, http, httpupgrade, and quic with TLS", name)
}

// SSPluginOpts returns the settings of a Shadowsocks plugin sing-box has, without the empty ones some
// links carry ("obfs=http;;obfs-host=a"), or why the core would refuse them, and with them the whole
// shared config. The form is SIP003's: key=value or key, separated by ";", a backslash escapes.
func SSPluginOpts(plugin, opts string) (string, error) {
	if plugin != "obfs-local" && plugin != "v2ray-plugin" {
		return opts, nil // the generator leaves out a plugin sing-box has not
	}
	var kept []string
	set := map[string]string{} // the first of a name counts
	for opts != "" {
		var key string
		var word []byte
		named, i := false, 0
		for ; i < len(opts) && opts[i] != ';'; i++ {
			switch c := opts[i]; {
			case c == '\\':
				if i++; i == len(opts) {
					return "", errors.New("they end in a backslash")
				}
				word = append(word, opts[i])
			case c == '=' && !named:
				key, word, named = string(word), nil, true
			default:
				word = append(word, c)
			}
		}
		one := opts[:i]
		opts = opts[min(i+1, len(opts)):]
		if one == "" {
			continue
		}
		if !named {
			key, word = string(word), []byte("1")
		}
		if key == "" {
			return "", fmt.Errorf("%q has no name", one)
		}
		if _, have := set[key]; !have {
			set[key] = string(word)
		}
		kept = append(kept, one)
	}
	switch plugin {
	case "obfs-local":
		if v, ok := set["obfs"]; ok && v != "http" && v != "tls" {
			return "", fmt.Errorf("obfs is %q, not http or tls", v)
		}
	case "v2ray-plugin":
		mode, ok := set["mode"]
		if _, tls := set["tls"]; mode == "quic" && !tls {
			return "", errors.New("the mode quic needs tls")
		}
		if ok && mode != "websocket" && mode != "quic" {
			return "", fmt.Errorf("mode is %q, not websocket or quic", mode)
		}
		if v, ok := set["mux"]; ok {
			if _, err := strconv.Atoi(v); err != nil {
				return "", fmt.Errorf("mux is %q, not a number", v)
			}
		}
		if raw, ok := set["certRaw"]; ok {
			der, err := base64.StdEncoding.DecodeString(raw)
			if err == nil {
				_, err = x509.ParseCertificate(der)
			}
			if err != nil { // sing-box 1.13 ends in a panic over it
				return "", errors.New("certRaw is not a certificate")
			}
		}
		if _, err := url.PathUnescape(set["path"]); err != nil {
			return "", fmt.Errorf("the path %q is not a valid one", set["path"])
		}
	}
	return strings.Join(kept, ";"), nil
}
