package importer

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"wayhop/internal/model"
)

// importProblem says why a parsed entry is not a connection worth storing, or "" when it is one.
//
// Every format reaches the profile through its own parser (a share link through finalize, a Clash
// proxy through proxyToEndpoint, a sing-box outbound through parseSingbox), and what one of them
// refused another let in: a sing-box outbound with no "server" was stored enabled with an empty
// one, which Validate refuses for a disabled endpoint too, so every Apply failed until the entry
// was deleted by hand. This is the part they share.
//
// It is asked at import only. Validate does not ask it: sing-box loads an outbound with an empty
// uuid or password, and refusing one there would fail the Apply of a profile that already holds it.
func importProblem(e *model.Endpoint) string {
	if e.Engine == model.EngineExternal || e.UsesRealm() {
		return "" // named by an interface or a rendezvous, not by a server
	}
	server := strings.TrimSpace(e.Server)
	if server == "" {
		return "no server address"
	}
	if ip := net.ParseIP(server); ip != nil {
		if ip.IsUnspecified() {
			// What a provider's "Traffic left" or "Expires" line carries in place of a server.
			return fmt.Sprintf("server %s is not an address a connection can be made to", server)
		}
	} else if ip, ok := NumericIPv4(server); ok && placeholderIP(ip) {
		// "120", "0x0", "0x7f.1": a numeric form canonicalServer left as written for naming no such
		// address. Saying which address it reads as tells the operator why ("120" is 0.0.0.120).
		return fmt.Sprintf("server %s (%s) is not an address a connection can be made to", server, ip)
	} else if strings.Trim(server, "0123456789.") == "" {
		return fmt.Sprintf("server %q is neither an IP address nor a host name", server)
	}
	secret := ""
	switch e.Protocol {
	case model.ProtoVLESS, model.ProtoVMess:
		secret = "uuid"
	case model.ProtoTrojan, model.ProtoAnyTLS:
		secret = "password"
	}
	if secret != "" {
		if s, _ := e.Params[secret].(string); strings.TrimSpace(s) == "" {
			// The core loads such an outbound and it never authenticates: an exit that only fails.
			return "no " + secret
		}
	}
	return ""
}

// canonicalServer writes a server given as an IPv4 address in a numeric form sing-box does not read
// (NumericIPv4: "3232235777", "192.168.257", "0xC0A80101") as the dotted address other clients
// connect to, and the TLS server name that only repeated it the same way. One that comes to no
// address a connection can be made to ("120" is 0.0.0.120) is left as written, for importProblem to
// refuse and the subscription to count among its info entries.
func canonicalServer(e *model.Endpoint) {
	e.CanonicalizeNames()
	raw := strings.TrimSpace(e.Server)
	ip, ok := NumericIPv4(raw)
	if !ok || placeholderIP(ip) {
		return
	}
	e.Server = ip.String()
	if e.TLS != nil && strings.TrimSpace(e.TLS.SNI) == raw {
		e.TLS.SNI = e.Server
	}
}

// checkedImport turns importProblem into the parser's own error.
func checkedImport(e *model.Endpoint, err error) (*model.Endpoint, error) {
	if err != nil {
		return nil, err
	}
	canonicalServer(e)
	if p := importProblem(e); p != "" {
		return nil, errors.New(p)
	}
	return e, nil
}

// userinfoSecret is the whole userinfo of a link whose secret is a password. url.Parse splits it at
// the first colon into a user and a password, and a password that holds a colon lost everything
// after it when only the user half was read.
func userinfoSecret(u *url.URL) string {
	s := u.User.Username()
	if pw, ok := u.User.Password(); ok && pw != "" {
		s += ":" + pw
	}
	return s
}
