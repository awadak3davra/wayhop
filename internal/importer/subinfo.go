package importer

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// PlaceholderServer reports a server no connection can be made to, which is what a provider puts in
// a subscription entry that only carries a message ("Traffic left: 120 GB", "Expires 2026-12-31") in
// its name: an empty, unspecified, loopback, multicast or broadcast host, a bare number that is no
// such address ("120" is 0.0.0.120), a host that is not a host name at all ("n/a", "Traffic left",
// an emoji), or port 0, 1 or one past 65535. -1 is "no port given" and leaves the host to decide.
// An IPv4 address in one of the numeric forms other clients read (NumericIPv4) is judged as that
// address.
func PlaceholderServer(host string, port int) bool {
	if port == 0 || port == 1 || port > 65535 || port < -1 {
		return true
	}
	host = strings.TrimSpace(strings.Trim(strings.TrimSpace(host), "[]"))
	if host == "" || strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return placeholderIP(ip)
	}
	if ip, ok := NumericIPv4(host); ok {
		return placeholderIP(ip)
	}
	if strings.Trim(host, "0123456789.") == "" {
		return true // "99999999999", "1.2.3.4.5": neither an address nor a name
	}
	return !hostNameShaped(host)
}

// placeholderIP reports an address no connection can be made to.
func placeholderIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil && (v4[0] == 0 || v4.Equal(net.IPv4bcast)) {
		return true // 0.0.0.0/8 is "this network", 255.255.255.255 the local broadcast
	}
	return ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast()
}

// NumericIPv4 reads an IPv4 address written the way inet_aton(3) takes it and net.ParseIP does not:
// one number for the whole address ("3232235777"), three parts with the last one 16 bits wide
// ("192.168.257"), two with the last one 24 bits wide ("192.11010305"), and parts in hex ("0xC0")
// or octal ("0300"). Clients that resolve the server through the system (Xray and its apps, curl)
// connect to such an address, so providers can list a server that way. sing-box does not read it:
// 1.12 refuses it as an invalid address and 1.13 asks DNS for it as a name, so the importer writes
// it in dotted form (canonicalServer). A dotted quad net.ParseIP takes is not one of these.
func NumericIPv4(host string) (net.IP, bool) {
	host = strings.TrimSpace(host)
	if host == "" || net.ParseIP(host) != nil {
		return nil, false
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	var addr uint64
	for i, p := range parts {
		base := 10
		switch {
		case len(p) > 2 && (p[:2] == "0x" || p[:2] == "0X"):
			base, p = 16, p[2:]
		case len(p) > 1 && p[0] == '0':
			base, p = 8, p[1:]
		}
		if p == "" || p[0] == '+' || p[0] == '-' {
			return nil, false
		}
		v, err := strconv.ParseUint(p, base, 32)
		if err != nil {
			return nil, false
		}
		if i < len(parts)-1 {
			if v > 255 {
				return nil, false
			}
			addr |= v << (24 - 8*uint(i))
			continue
		}
		// The last part fills every byte the parts before it left.
		if v >= 1<<(8*uint(5-len(parts))) {
			return nil, false
		}
		addr |= v
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)).To4(), true
}

// misreadNumericServer reports a server written as a number that reads as an address in 0.0.0.0/8
// other than 0.0.0.0 itself ("120" is 0.0.0.120 to inet_aton; Go's resolver asks DNS for it as a name)
// on a port a server can have. No client connects to it, so it is still refused, but nothing in it says
// "message": a provider's info entry uses 0.0.0.0, port 0 or 1, a name or the placeholder account. An
// entry named like a server with such a host is a server whose address came out wrong, and its line is
// reported as not imported, with the reason, rather than shown as the provider's message (issue #1).
func misreadNumericServer(host string, port int) bool {
	if port < 2 || port > 65535 {
		return false
	}
	ip, ok := NumericIPv4(strings.Trim(strings.TrimSpace(host), "[]"))
	return ok && ip.To4() != nil && ip.To4()[0] == 0 && !ip.IsUnspecified()
}

// infoEntry decides a share-link line from its server, port, account and name: a placeholder address,
// the placeholder account or a status-message name, except a misread numeric server under a name that
// reads as a server's (misreadNumericServer).
func infoEntry(host string, port int, zeroID bool, name string) bool {
	if zeroID || InfoName(name) {
		return true
	}
	return PlaceholderServer(host, port) && !misreadNumericServer(host, port)
}

// PlaceholderCredential reports the all-zero UUID, which provider panels (Remnawave among them) put
// in the entries that only carry a message: no server accepts it as an account.
func PlaceholderCredential(id string) bool {
	id = strings.TrimSpace(id)
	return len(id) == 36 && strings.Trim(id, "0-") == "" && strings.Count(id, "-") == 4
}

// hostNameShaped reports a string that can be a DNS name: dot-separated labels of 1 to 63 letters,
// digits, '-' or '_' (an internationalized name may come unencoded, so any Unicode letter counts),
// none starting or ending with '-', 253 bytes at most, one trailing dot allowed.
func hostNameShaped(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) {
				continue
			}
			return false
		}
	}
	return true
}

// infoNamePatterns are the openings of a provider's status message sent as an entry's name: traffic
// left or used, an expiry date, days left, a reset, in English and Russian, a name that is only a
// date or only an amount of data, and a promotion. They are read after the name's leading emoji and
// punctuation, so "📅 Expires 2026-12-31" is one and "🇩🇪 Germany | expires soon" (a server whose name
// ends with the account's state, which some providers append to every entry) is not.
var infoNamePatterns = []*regexp.Regexp{
	regexp.MustCompile(`^(traffic|data|bandwidth)\s*(left|remaining|used|limit|:|\d)`),
	regexp.MustCompile(`^(remaining|left|used)\s*(traffic|data|:|\d)`),
	regexp.MustCompile(`^(expires?|expired|expiry|expiration|valid\s+(until|till|thru|through))\b`),
	regexp.MustCompile(`^(subscription|plan|account)\s*(expires?|expired|ends?|until|valid|active\s+until|:)`),
	regexp.MustCompile(`^(\d+\s*)?days?\s*(left|remaining)\b`),
	regexp.MustCompile(`^(resets?|reset\s+in)\s*(in|on|at|:|\d)`),
	regexp.MustCompile(`^(осталось|остаток|истекает|истек|истёк|действует\s+до|действительна\s+до|активна\s+до|до\s+окончания|окончание|сброс|использовано)`),
	regexp.MustCompile(`^(трафик|подписка)\s*(:|\d|до|осталось|остаток|использ|истека|активна|действ)`),
	regexp.MustCompile(`^\d+\s*(дн(ей|я|ь)|день)($|[^\p{L}])`),
	regexp.MustCompile(`^\d{1,4}[./-]\d{1,2}[./-]\d{1,4}(\s+\d{1,2}:\d{2}(:\d{2})?)?$`),
	regexp.MustCompile(`^[\d.,]+\s*([kmgt]i?b|[кмгт]б)(\s*(/|из|of)\s*[\d.,]+\s*([kmgt]i?b|[кмгт]б))?$`),
	regexp.MustCompile(`^(promo|промо)`),
	regexp.MustCompile(`t\.me/`),
}

// InfoName reports an entry name that is a provider's status message rather than a server's name
// (infoNamePatterns). A subscription entry so named is the provider talking, whatever its address.
func InfoName(name string) bool {
	n := strings.ToLower(strings.TrimLeftFunc(strings.TrimSpace(name), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}))
	n = strings.TrimSpace(n)
	if n == "" {
		return false
	}
	for _, re := range infoNamePatterns {
		if re.MatchString(n) {
			return true
		}
	}
	return false
}

// SubInfoLine is one share-link line of a subscription whose server is a placeholder: Line is its
// 1-based line number as ParseSubscription counts it (and names it in its errors), Name its display
// name, which is the provider's message.
type SubInfoLine struct {
	Line int
	Name string
}

// SubscriptionInfoLines finds the share-link lines of a subscription that are a provider's messages
// rather than servers, whether or not the parser accepts them (it refuses most: no address). Only the
// share-link and base64 forms are read; a Clash, sing-box or Surge document is left to the caller,
// which sees its entries as parsed endpoints.
func SubscriptionInfoLines(text string) []SubInfoLine {
	text = strings.TrimSpace(strings.TrimPrefix(text, utf8BOM))
	if docTooLong(text) != "" {
		return nil // ParseSubscription does not read it either
	}
	if looksLikeClash(text) || looksLikeSingbox(text) || looksLikeSurge(text) {
		return nil
	}
	if !strings.Contains(text, "://") && !strings.Contains(text, "[Interface]") {
		if dec := decodeB64(text); dec != "" {
			text = dec
		}
	}
	if docTooLong(text) != "" {
		return nil
	}
	var out []SubInfoLine
	n := 0
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if n++; n > maxEntries {
			return nil
		}
		if len(line) > maxEntrySize {
			continue
		}
		if name, ok := infoLineName(line); ok {
			out = append(out, SubInfoLine{Line: i + 1, Name: name})
		}
	}
	return out
}

// infoLineName reads a share link's server, port and name without parsing the protocol, and returns
// the name when the server is a placeholder. A line it cannot read is not one.
func infoLineName(line string) (string, bool) {
	i := strings.Index(line, "://")
	if i <= 0 || strings.ContainsAny(line[:i], " \t") {
		return "", false
	}
	scheme := strings.ToLower(line[:i])
	if scheme == "vmess" {
		// vmess://base64({"add": ..., "port": ..., "ps": ...})
		body := line[i+3:]
		if j := strings.IndexByte(body, '#'); j >= 0 {
			body = body[:j]
		}
		var v struct {
			Add  string          `json:"add"`
			Port json.RawMessage `json:"port"`
			PS   string          `json:"ps"`
			ID   string          `json:"id"`
		}
		dec := decodeB64(body)
		if dec == "" || json.Unmarshal([]byte(dec), &v) != nil {
			return "", false
		}
		port, _ := strconv.Atoi(strings.Trim(string(v.Port), `"`))
		if strings.TrimSpace(v.PS) == "" || !infoEntry(v.Add, port, PlaceholderCredential(v.ID), v.PS) {
			return "", false
		}
		return v.PS, true
	}
	u, err := url.Parse(line)
	if err != nil {
		// An authority no URL parser takes ("Traffic left" as the host) still has its name after '#'.
		if j := strings.LastIndexByte(line, '#'); j >= 0 {
			if name, uerr := url.PathUnescape(line[j+1:]); uerr == nil && InfoName(name) {
				return name, true
			}
		}
		return "", false
	}
	name := u.Fragment
	host, portStr := u.Hostname(), u.Port()
	// ss://base64(method:password@host:port)#name, the legacy form: the authority is the blob.
	if u.User == nil && portStr == "" && host != "" {
		if dec := decodeB64(u.Host); dec != "" {
			if at := strings.LastIndexByte(dec, '@'); at >= 0 {
				h, p, serr := net.SplitHostPort(dec[at+1:])
				if serr != nil {
					return "", false
				}
				host, portStr = h, p
			}
		}
	}
	port, perr := strconv.Atoi(portStr)
	if perr != nil {
		port = -1 // no port given: the host alone decides
	}
	zeroID := u.User != nil && PlaceholderCredential(u.User.Username())
	if strings.TrimSpace(name) == "" || !infoEntry(host, port, zeroID, name) {
		return "", false
	}
	return name, true
}
