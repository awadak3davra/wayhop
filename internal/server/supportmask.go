package server

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"wayhop/internal/model"
)

var notInID = regexp.MustCompile(`[^a-z0-9]+`)

// serverMask returns what hides the profile's servers in a text meant for somebody else: each becomes
// "server1", "server2", one name for one server, so the reader can still tell them apart. An imported
// connection's id is made of its server's address, the dots turned into dashes ("vless-198-51-100-4-443"),
// and its name often holds it too, so the address is looked for in both spellings.
func serverMask(p model.Profile) func(string) string {
	alias := map[string]string{}
	var forms []string
	n := 0
	for i := range p.Endpoints {
		e := &p.Endpoints[i]
		hosts := e.ServerAddresses()
		if ip, _ := e.Params["endpoint_ip"].(string); ip != "" {
			hosts = append(hosts, ip)
		}
		if r, _ := model.Hy2RealmOf(e); r != nil {
			hosts = append(hosts, r.Host)
		}
		if e.TLS != nil {
			hosts = append(hosts, e.TLS.SNI)
		}
		if e.Transport != nil {
			hosts = append(hosts, e.Transport.Host)
		}
		for _, h := range hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" || alias[h] != "" {
				continue
			}
			n++
			for _, f := range []string{h, strings.Trim(notInID.ReplaceAllString(h, "-"), "-")} {
				if f != "" && alias[f] == "" {
					alias[f] = fmt.Sprintf("server%d", n)
					forms = append(forms, f)
				}
			}
		}
	}
	if len(forms) == 0 {
		return func(s string) string { return s }
	}
	// The longest first: "vpn.example.test" is not "vpn." and the mask of "example.test".
	slices.SortStableFunc(forms, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	word := func(c byte) bool { return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' }
	for i, f := range forms {
		q := regexp.QuoteMeta(f)
		if word(f[0]) {
			q = `\b` + q
		}
		if word(f[len(f)-1]) {
			q += `\b`
		}
		forms[i] = q
	}
	re := regexp.MustCompile(`(?i)(?:` + strings.Join(forms, "|") + `)`)
	return func(s string) string {
		return re.ReplaceAllStringFunc(s, func(m string) string { return alias[strings.ToLower(m)] })
	}
}
