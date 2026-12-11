package importer

import (
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// PlaceholderServer reports a server no connection can be made to, which is what a provider puts in
// a subscription entry that only carries a message ("Traffic left: 120 GB", "Expires 2026-12-31") in
// its name: an empty or unspecified host, a loopback one, a bare number ("120"), or port 0 or 1.
func PlaceholderServer(host string, port int) bool {
	if port == 0 || port == 1 {
		return true
	}
	host = strings.TrimSpace(strings.Trim(strings.TrimSpace(host), "[]"))
	if host == "" || strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsUnspecified() || ip.IsLoopback()
	}
	return strings.Trim(host, "0123456789.") == "" // "120", "1.2.3": neither an address nor a name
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
	if looksLikeClash(text) || looksLikeSingbox(text) || looksLikeSurge(text) {
		return nil
	}
	if !strings.Contains(text, "://") && !strings.Contains(text, "[Interface]") {
		if dec := decodeB64(text); dec != "" {
			text = dec
		}
	}
	var out []SubInfoLine
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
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
		}
		dec := decodeB64(body)
		if dec == "" || json.Unmarshal([]byte(dec), &v) != nil {
			return "", false
		}
		port, _ := strconv.Atoi(strings.Trim(string(v.Port), `"`))
		if strings.TrimSpace(v.PS) == "" || !PlaceholderServer(v.Add, port) {
			return "", false
		}
		return v.PS, true
	}
	u, err := url.Parse(line)
	if err != nil {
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
	if strings.TrimSpace(name) == "" || !PlaceholderServer(host, port) {
		return "", false
	}
	return name, true
}
