package server

import (
	"html"
	"net"
	"net/http"
	"strings"
	"time"
)

// A page opened by a name the router does not call its own (hostAllowGuard) used to get the words "host
// not allowed", in English, with nothing about what to do. Two people meet it:
//
//   - One typed the panel's own HTTPS name without "https://", and a browser opens name:port over plain
//     HTTP. They are sent to the HTTPS address. The answer holds nothing of the panel, and there the
//     browser holds the name to its certificate, so a name rebound to this router gains nothing by it.
//   - One uses a name of their own for the router. They get a page that says where to open the panel.
//
// Everything else (scripts, /api, other sites' requests, anyone outside the router's own network) gets the
// fixed words as before. The name asked for is never repeated.
const (
	hostRefusedTitle = "The panel does not open by this name"
	hostRefusedWhy   = "The router does not know this name as its own. WayHop refuses such pages so that a website cannot reach the panel through your browser."
	hostRefusedOpen  = "Open the panel by the router's address:"
	hostRefusedAdd   = "To use this name too, add it there: Settings, \"{0}\"."
	hostRefusedField = "Addresses the panel opens by"
)

// hostRefused answers r and reports whether it did.
func (s *Server) hostRefused(d *hostDecider, w http.ResponseWriter, r *http.Request) bool {
	dest := r.Header.Get("Sec-Fetch-Dest")
	if r.Method != http.MethodGet && r.Method != http.MethodHead || r.URL.Path != "/" ||
		!strings.Contains(r.Header.Get("Accept"), "text/html") || dest != "" && dest != "document" {
		return false
	}
	proxied := viaRouterProxy(r)
	if r.TLS == nil && !proxied && d.certName(r.Host) {
		// "" when the certificate has run out: there is nowhere better to send them than the page below.
		if to := panelHTTPSTarget(s.currentPanelCert(), r, time.Now()); to != "" {
			http.Redirect(w, r, to+"/", http.StatusFound)
			return true
		}
	}
	ip, peer := localIP(r), peerIP(r)
	if proxied || ip == nil || !ip.IsPrivate() || peer == nil || !peer.IsPrivate() {
		return false
	}
	u := html.EscapeString("http://" + net.JoinHostPort(ip.String(), localPort(r)) + "/")
	lang := pageLanguage(r.Header.Get("Accept-Language"))
	say := func(sentence string) string { return html.EscapeString(panelWords(s.ui, lang, sentence)) }
	dir := ""
	if lang == "fa" {
		dir = ` dir="rtl"`
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	if r.Method == http.MethodHead {
		return true
	}
	_, _ = w.Write([]byte(`<!doctype html><html lang="` + lang + `"` + dir + `><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width"><meta name="color-scheme" content="light dark"><title>WayHop</title>` +
		"<h1>" + say(hostRefusedTitle) + "</h1><p>" + say(hostRefusedWhy) + "</p><p>" + say(hostRefusedOpen) + ` <a href="` + u + `">` + u + "</a></p><p>" +
		strings.Replace(say(hostRefusedAdd), "{0}", say(hostRefusedField), 1) + "</p></html>\n"))
	return true
}

// certName reports whether host is one of the panel certificate's names, which are let in over TLS only.
func (d *hostDecider) certName(host string) bool {
	h := normalizeHost(host)
	return h != "" && d.tlsOnly != nil && d.matches(d.tlsOnly(), h)
}

// pageLanguage is the first language of an Accept-Language header the panel has a dictionary for, or "en".
// Browsers list them in the reader's order.
func pageLanguage(accept string) string {
	for tag := range strings.SplitSeq(accept, ",") {
		tag, _, _ = strings.Cut(strings.TrimSpace(tag), ";")
		base, _, _ := strings.Cut(strings.ToLower(tag), "-")
		switch base {
		case "en", "ru", "uk", "be", "de", "es", "fr", "pt", "tr", "fa":
			return base
		case "zh":
			return "zh-CN"
		}
	}
	return "en"
}
