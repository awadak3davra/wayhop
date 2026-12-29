package server

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// supportScrub hides, in a text meant for somebody else, what opens something and what says who and where
// the owner is. The report carries log lines, and a log line may quote anything: a server's answer, a
// link, the site a device asked for. So a value goes by two ways: the secrets the settings and the
// connections hold are looked for as they are, and what gives itself away by its shape (a key, a link, a
// name on the internet, a public address, a MAC) is replaced wherever it stands. One value keeps one
// alias ("site2", "ip1") through the whole report, so its reader can still tell two of them apart.
type supportScrub struct {
	server func(string) string
	known  []knownSecret   // the longest first: one may be a part of another
	ids    map[string]bool // of the connections and the groups, as server leaves them
	alias  map[string]string
	count  map[string]int
}

type knownSecret struct{ value, instead string }

// secretField matches the names of the fields whose values open something: in a connection's parameters,
// whose set is each protocol's own, and in the settings.
var secretField = regexp.MustCompile(`(?i)key|pass|secret|psk|token|uuid|user|auth|cookie|path|short_?id|sid$|pin|hwid|login|obfs|seed|account|licen|cert|header|url|plugin_opts|peer_id`)

// plainValues are values such fields often hold that are no secret and also ordinary words of a log.
var plainValues = map[string]bool{"auto": true, "none": true, "true": true, "false": true, "default": true, "password": true,
	"user": true, "admin": true, "root": true, "tunnel": true, "system": true, "salamander": true, "sha1": true, "sha256": true, "sha512": true}

func newSupportScrub(c config.Config, p model.Profile) *supportScrub {
	x := &supportScrub{server: serverMask(p), ids: map[string]bool{}, alias: map[string]string{}, count: map[string]int{}}
	seen := map[string]bool{}
	add := func(value, instead string) {
		for _, v := range []string{value, url.QueryEscape(value), url.PathEscape(value)} {
			if utf8.RuneCountInString(v) < 4 && instead == "[secret]" || v == "" || seen[v] || plainValues[strings.ToLower(v)] {
				continue
			}
			seen[v] = true
			x.known = append(x.known, knownSecret{v, instead})
		}
	}
	addSecret := func(v string) {
		add(v, "[secret]")
		// A link's token also turns up without the link: a part of its path, or a value of its query.
		if u, err := url.Parse(v); err == nil && u.Host != "" {
			parts := strings.Split(u.Path, "/")
			for _, vs := range u.Query() {
				parts = append(parts, vs...)
			}
			for _, part := range parts {
				if len(part) >= 8 {
					add(part, "[secret]")
				}
			}
		}
	}
	for i := range p.Endpoints {
		x.ids[x.server(p.Endpoints[i].ID)] = true
		eachField(toAny(p.Endpoints[i]), "", func(field, v string) {
			if secretField.MatchString(field) {
				addSecret(v)
			}
		})
	}
	for i := range p.Groups {
		x.ids[x.server(p.Groups[i].ID)] = true
	}
	// What an export without secrets masks is a secret here too, so a new one needs no second list.
	eachMasked(toAny(c), toAny(c.Redacted()), addSecret)
	eachField(toAny(c.Warp), "", func(field, v string) {
		if secretField.MatchString(field) {
			addSecret(v)
		}
	})
	if c.CoreOverride != "" {
		var o any
		if json.Unmarshal([]byte(c.CoreOverride), &o) == nil {
			eachField(o, "", func(field, v string) {
				if secretField.MatchString(field) {
					addSecret(v)
				}
			})
		}
	}
	for _, ch := range c.Telegram.Chats {
		add(ch.Name, "[telegram]")
		add(strings.TrimPrefix(strconv.FormatInt(ch.ID, 10), "-"), "[telegram]")
	}
	for _, id := range c.Telegram.StaleMenus {
		add(strings.TrimPrefix(strconv.FormatInt(id, 10), "-"), "[telegram]")
	}
	if c.PanelTLS != nil && c.PanelTLS.ACME != nil {
		add(c.PanelTLS.ACME.Domain, "[panel name]")
		if label, _, _ := strings.Cut(c.PanelTLS.ACME.Domain, "."); len(label) >= 4 {
			add(label, "[panel name]")
		}
	}
	slices.SortStableFunc(x.known, func(a, b knownSecret) int { return len(b.value) - len(a.value) })
	return x
}

// toAny is v as its JSON reads, nil when it has none.
func toAny(v any) (out any) {
	if b, err := json.Marshal(v); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

// eachField calls f with every text inside v and the name of the field it is in. The entries of a list, and
// of an object in a field that is itself secret ("headers"), go by the name of that field.
func eachField(v any, field string, f func(field, text string)) {
	switch v := v.(type) {
	case string:
		f(field, v)
	case []any:
		for _, e := range v {
			eachField(e, field, f)
		}
	case map[string]any:
		for k, e := range v {
			if field != "" && secretField.MatchString(field) {
				k = field
			}
			eachField(e, k, f)
		}
	}
}

// eachMasked calls f with every text of v that masked, the same value without its secrets, does not show.
func eachMasked(v, masked any, f func(string)) {
	switch v := v.(type) {
	case string:
		if m, _ := masked.(string); m != v {
			f(v)
		}
	case []any:
		m, _ := masked.([]any)
		for i, e := range v {
			if i < len(m) {
				eachMasked(e, m[i], f)
			} else {
				eachMasked(e, nil, f)
			}
		}
	case map[string]any:
		m, _ := masked.(map[string]any)
		for k, e := range v {
			eachMasked(e, m[k], f)
		}
	}
}

func (x *supportScrub) as(kind, value string) string {
	key := kind + " " + strings.ToLower(value)
	if x.alias[key] == "" {
		x.count[kind]++
		x.alias[key] = kind + strconv.Itoa(x.count[kind])
	}
	return x.alias[key]
}

var (
	reLink     = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*)://([^\s"<>]*)`)
	reEmail    = regexp.MustCompile(`[\p{L}\p{N}._%+-]+@(?:[\p{L}\p{N}_-]+\.)+[\p{L}\p{N}-]{2,}`)
	reBotToken = regexp.MustCompile(`\b\d{6,}:[\w-]{30,}`)
	reUUID     = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reBase64   = regexp.MustCompile(`[A-Za-z0-9+/]{22,}={1,2}`)
	reLongRun  = regexp.MustCompile(`[A-Za-z0-9+_-]{32,}`)
	reMAC      = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b`)
	reName     = regexp.MustCompile(`(?i)(?:[\p{L}\p{N}_](?:[\p{L}\p{N}_-]*[\p{L}\p{N}_])?\.)+(?:xn--[a-z0-9-]{2,59}|server\d+|\p{L}{2,24})`)
	reIPv6     = regexp.MustCompile(`(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:(?:\.\d{1,3}){3})?`)
	reIPv4     = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	reDashedIP = regexp.MustCompile(`\b\d{1,3}(?:-\d{1,3}){3}\b`)
	reGoneID   = regexp.MustCompile(`\b(vless|vmess|trojan|shadowsocks|hysteria2|tuic|anytls|wireguard|amneziawg|openvpn|snell|openconnect|ssh|socks|http)-([a-z0-9-]+)-(\d{1,5})\b`)
)

// Schemes whose address is only a host: a page, a list, a resolver. Of any other link (vless://, ss://,
// tg://) all that follows is the connection itself.
var hostSchemes = map[string]bool{"http": true, "https": true, "ws": true, "wss": true, "tcp": true, "udp": true,
	"tls": true, "quic": true, "h3": true, "socks": true, "socks5": true, "socks5h": true}

// text returns s with all of that replaced.
func (x *supportScrub) text(s string) string {
	if s == "" {
		return s
	}
	for _, k := range x.known {
		s = replaceKnown(s, k)
	}
	s = reLink.ReplaceAllStringFunc(s, func(m string) string {
		scheme, rest, _ := strings.Cut(m, "://")
		if !hostSchemes[strings.ToLower(scheme)] {
			return scheme + "://…"
		}
		i := strings.IndexAny(rest, "/?#")
		tail := ""
		if i >= 0 {
			if len(rest) > i+1 {
				tail = "/…"
			}
			rest = rest[:i]
		}
		return scheme + "://" + rest[strings.LastIndexByte(rest, '@')+1:] + tail
	})
	s = x.server(s)
	s = reEmail.ReplaceAllString(s, "[email]")
	s = reBotToken.ReplaceAllString(s, "[key]")
	s = reUUID.ReplaceAllString(s, "[uuid]")
	s = reBase64.ReplaceAllString(s, "[key]")
	s = reLongRun.ReplaceAllStringFunc(s, func(m string) string {
		if !x.ids[m] && strings.ContainsAny(m, "0123456789") && strings.ContainsFunc(m, unicode.IsLetter) {
			return "[key]"
		}
		return m
	})
	s = reMAC.ReplaceAllStringFunc(s, func(m string) string { return x.as("mac", strings.ReplaceAll(m, "-", ":")) })
	s = x.names(s)
	s = reIPv6.ReplaceAllStringFunc(s, x.ipv6)
	s = reIPv4.ReplaceAllStringFunc(s, x.ip)
	// A connection made from a link is called by its server's address with dashes for dots, and the log
	// still names one that has been deleted since, whose server serverMask does not know.
	s = reDashedIP.ReplaceAllStringFunc(s, func(m string) string {
		if dotted := strings.ReplaceAll(m, "-", "."); x.ip(dotted) != dotted {
			return x.ip(dotted)
		}
		return m
	})
	return reGoneID.ReplaceAllStringFunc(s, func(m string) string {
		p := reGoneID.FindStringSubmatch(m)
		if x.ids[m] || strings.HasPrefix(p[2], "server") || strings.HasPrefix(p[2], "ip") {
			return m
		}
		return p[1] + "-" + x.as("gone", p[2]) + "-" + p[3]
	})
}

// replaceKnown replaces a known value. A short one only where it stands alone: a password "stan" is not
// the middle of "standard".
func replaceKnown(s string, k knownSecret) string {
	if len(k.value) >= 12 {
		return strings.ReplaceAll(s, k.value, k.instead)
	}
	letter := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	var out strings.Builder
	for {
		i := strings.Index(s, k.value)
		if i < 0 {
			break
		}
		end := i + len(k.value)
		before, _ := utf8.DecodeLastRuneInString(s[:i])
		after, _ := utf8.DecodeRuneInString(s[end:])
		first, _ := utf8.DecodeRuneInString(k.value)
		last, _ := utf8.DecodeLastRuneInString(k.value)
		out.WriteString(s[:i])
		if i > 0 && letter(before) && letter(first) || end < len(s) && letter(after) && letter(last) {
			out.WriteString(k.value)
		} else {
			out.WriteString(k.instead)
		}
		s = s[end:]
	}
	if out.Len() == 0 {
		return s
	}
	return out.String() + s
}

// openNames are hosts every WayHop asks, so naming one says nothing about its owner; with a dot in front,
// the names under it too.
var openNames = []string{"wayhop.lan", "github.com", "raw.githubusercontent.com", ".github.com", ".openwrt.org", "www.gstatic.com",
	".letsencrypt.org", "api.telegram.org", "www.duckdns.org", "dns.google", "cloudflare-dns.com", "dns.quad9.net"}

// fileEndings are the endings a file of the router has and a name on the internet does not.
var fileEndings = map[string]bool{"json": true, "jsonc": true, "conf": true, "log": true, "go": true, "srs": true, "db": true, "gz": true,
	"bak": true, "nft": true, "lst": true, "txt": true, "tmp": true, "pem": true, "crt": true, "key": true, "ko": true, "lock": true,
	"pid": true, "sock": true, "good": true, "invalid": true}

func (x *supportScrub) names(s string) string {
	var out strings.Builder
	last := 0
	for _, at := range reName.FindAllStringIndex(s, -1) {
		m := s[at[0]:at[1]]
		after, _ := utf8.DecodeRuneInString(s[at[1]:])
		if unicode.IsLetter(after) && after != utf8.RuneError || unicode.IsDigit(after) || after == '_' {
			continue // "1.12.17-beta2", "serve.func1"
		}
		if after == '(' && traceLine(s[:at[0]]) || openName(m) || fileName(m) || after != '/' && systemFile(s[:at[0]], m) {
			continue
		}
		out.WriteString(s[last:at[0]])
		out.WriteString(x.as("site", m))
		last = at[1]
	}
	return out.String() + s[last:]
}

// traceLine says that a line begins right here but for blanks and a package's path: "\tnet/http.(*conn)…",
// the way a crash lists the functions it was in.
func traceLine(before string) bool {
	line := strings.TrimLeft(before[strings.LastIndexByte(before, '\n')+1:], "\t ")
	return !strings.ContainsAny(line, " \t:=\"")
}

// systemFile says that m is a script or a library in a folder of the firmware's own: "sh" and "so" are also
// countries, and names of sites end in them.
func systemFile(before, m string) bool {
	path := before[strings.LastIndexAny(before, " \t\n\"'=(:,")+1:]
	return slices.ContainsFunc([]string{"/lib/", "/usr/lib/", "/etc/init.d/", "/opt/etc/init.d/"}, func(dir string) bool { return strings.HasPrefix(path, dir) }) &&
		strings.HasSuffix(path, "/") && (strings.HasSuffix(m, ".sh") || strings.HasSuffix(m, ".so"))
}

func openName(m string) bool {
	m = strings.ToLower(m)
	return slices.ContainsFunc(openNames, func(n string) bool { return m == n || n[0] == '.' && strings.HasSuffix(m, n) })
}

func fileName(m string) bool {
	labels := strings.Split(strings.ToLower(m), ".")
	return !slices.ContainsFunc(labels[1:], func(l string) bool { return !fileEndings[l] })
}

var openAddresses = map[string]bool{"1.1.1.1": true, "1.0.0.1": true, "8.8.8.8": true, "8.8.4.4": true, "9.9.9.9": true}

var fakeIPs = netip.MustParsePrefix("198.18.0.0/15")

// ip hides an address that is somebody's place on the internet. One of the home network says nothing
// outside it and is what a reader of the log goes by.
func (x *supportScrub) ip(m string) string {
	a, err := netip.ParseAddr(m)
	if err != nil {
		return m
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.Is4() && a.IsLinkLocalUnicast() ||
		openAddresses[a.String()] || a.Is4() && fakeIPs.Contains(a) || a.String() == "255.255.255.255" {
		return m
	}
	return x.as("ip", a.String())
}

// ipv6 is ip for what may be an IPv6 address: a time of day has colons too, a colon may only follow the
// address, and one cut short by the end of a line is still most of an address.
func (x *supportScrub) ipv6(m string) string {
	tail := ""
	if strings.HasSuffix(m, ":") && !strings.HasSuffix(m, "::") {
		m, tail = m[:len(m)-1], ":"
	}
	if _, err := netip.ParseAddr(m); err == nil {
		return x.ip(m) + tail
	}
	if strings.ContainsFunc(m, func(r rune) bool { return r > '9' && r != ':' }) &&
		slices.ContainsFunc(strings.Split(m, ":"), func(g string) bool { return len(g) > 2 }) {
		return x.as("ip", m) + tail
	}
	return m + tail
}

// all replaces every text inside the value v points at, so a field added to the report later is covered
// without a word here. Slices and maps are replaced by copies: the report borrows some from the running
// daemon.
func (x *supportScrub) all(v any) { x.walk(reflect.ValueOf(v).Elem()) }

func (x *supportScrub) walk(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(x.text(v.String()))
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).Tag.Get("scrub") != "-" {
				x.walk(v.Field(i))
			}
		}
	case reflect.Slice:
		if v.IsNil() {
			return
		}
		c := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		reflect.Copy(c, v)
		for i := range c.Len() {
			x.walk(c.Index(i))
		}
		v.Set(c)
	case reflect.Bool, reflect.Int, reflect.Int64, reflect.Float64:
	default:
		// Not reached by the types the report has: TestSupportReportKinds walks them.
		panic(fmt.Sprintf("support report: no rule for a field of kind %s", v.Kind()))
	}
}
