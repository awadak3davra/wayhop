package util

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"
	"unicode"
)

// DNSName is a site's name the way DNS and TLS carry it: lower case, no final dot, and what is not Latin
// in its xn-- form ("Пример.рф" is xn--e1afmkfd.xn--p1ai). sing-box and dnsmasq compare a rule's name
// with that, letter by letter, so one written otherwise matched nothing, and dnsmasq refused its whole
// file over a letter outside ASCII. A leading dot stays. A name with no such form comes back lowercased.
func DNSName(s string) string {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if ASCII(s) || strings.ContainsFunc(s, notInDNSName) {
		return s
	}
	name, dot := strings.CutPrefix(s, ".")
	// net/http has the tables for this (IDNA) in it and writes a request's Host in the xn-- form.
	var b bytes.Buffer
	if (&http.Request{Method: "GET", URL: &url.URL{Scheme: "http", Host: name, Path: "/"}}).Write(&b) != nil {
		return s
	}
	_, rest, _ := strings.Cut(b.String(), "\r\nHost: ")
	name, _, ok := strings.Cut(rest, "\r\n")
	if !ok || !ASCII(name) || name == "" || strings.ContainsAny(name, ":@/ ") || strings.Contains(name, "..") {
		return s
	}
	if dot {
		return "." + name
	}
	return name
}

// notInDNSName are the runes no name's xn-- form stands for here. A letter with its mark apart ("и" and
// U+0306, as macOS copies a "й") would come out as another name.
func notInDNSName(r rune) bool {
	return r >= 0x300 && r <= 0x36F || r >= 0x80 && !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r)
}

// ASCII reports whether s holds ASCII alone.
func ASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
