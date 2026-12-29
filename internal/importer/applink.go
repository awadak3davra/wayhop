package importer

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// applink.go reads the links by which a provider's page hands a subscription to an app:
// "happ://add/https://…", "sing-box://import-remote-profile?url=…", "sub://<base64>". The address this
// router needs is inside, and the person has nothing else to copy: the page shows only the button.

// errAppOnly is a link whose address only the app it was made for can read.
var errAppOnly = errors.New("this link is encrypted for one app only: ask the provider for the subscription address itself, which starts with https://")

var (
	appOnlyLink = regexp.MustCompile(`(?i)^crypt[a-z0-9]*/`)
	// linkParam is where the link stands in "clash://install-config?url=…" and its like.
	linkParam  = regexp.MustCompile(`(?i)[?&](?:url|link)=`)
	linkInside = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://[^\s#]+(?:#[^\r\n]*)?$`)
	webLink    = regexp.MustCompile(`(?i)^https?://`)
)

// AppLink returns the link inside an app's own one, a subscription's address or one connection, and
// any other text as it is. An address loses the "#name" the app shows for it.
func AppLink(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	for range 3 { // Shadowrocket wraps twice: shadowrocket://add/sub://…
		scheme, rest, ok := strings.Cut(raw, "://")
		if !ok || webLink.MatchString(raw) {
			break
		}
		// A connection's own link has its login there, an app's has the name of an action.
		if i := strings.IndexAny(rest+"/", "/?#"); strings.Contains(rest[:i], "@") {
			break
		}
		if appOnlyLink.MatchString(rest) {
			return "", errAppOnly
		}
		inner := insideAppLink(strings.ToLower(scheme), rest)
		if inner == "" {
			break
		}
		raw = inner
	}
	return raw, nil
}

// insideAppLink is what one app link carries, or "".
func insideAppLink(scheme, rest string) string {
	if scheme == "sub" {
		body, _, _ := strings.Cut(rest, "?")
		body, _, _ = strings.Cut(body, "#")
		return innerLink(decodeB64(body))
	}
	_, path, _ := strings.Cut(rest, "/") // after the action: "add/https://…"
	for _, v := range []string{path, rest} {
		if in := innerLink(v); in != "" {
			return in
		}
		if in := innerLink(unescaped(v)); in != "" {
			return in
		}
	}
	at := linkParam.FindStringIndex(rest)
	if at == nil {
		return ""
	}
	v := rest[at[1]:]
	if linkInside.MatchString(v) {
		// Put in as it is, so its own "&" cannot be told from the app's: only the app's name is dropped.
		if i := strings.LastIndex(v, "&name="); i > 0 {
			v = v[:i]
		}
		return innerLink(v)
	}
	if i := strings.IndexAny(v, "&#"); i >= 0 {
		v = v[:i]
	}
	return innerLink(unescaped(v))
}

// innerLink is v when it is a link. A connection keeps its "#name", which is the connection's own.
func innerLink(v string) string {
	v = strings.TrimSpace(v)
	if !linkInside.MatchString(v) {
		return ""
	}
	if webLink.MatchString(v) {
		v, _, _ = strings.Cut(v, "#")
	}
	return v
}

func unescaped(v string) string {
	u, err := url.PathUnescape(v)
	if err != nil {
		return ""
	}
	return u
}
