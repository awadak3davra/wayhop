package model

import (
	"strings"
	"testing"
)

func TestTypedEntries(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":                             "example.com",
		" Example.com ":                           "Example.com",
		".example.com":                            ".example.com",
		"www.example.com":                         "www.example.com", // typed so, meant so
		"https://www.Example.com/watch?v=1,2":     "example.com",
		"http://example.com":                      "example.com",
		"HTTPS://example.com:8443/#/a":            "example.com",
		"https://me:pw@example.com/":              "example.com",
		"https://www.example/":                    "www.example",
		"https://192.0.2.7/admin":                 "192.0.2.7",
		"https://[2001:db8::7]:8443/":             "2001:db8::7",
		"example.com/watch":                       "example.com",
		"example.com:443":                         "example.com",
		"a.example, b.example;192.0.2.0/24,":      "a.example|b.example|192.0.2.0/24",
		"https://a.example/x,y https://b.example": "a.example|b.example",
		"пример.рф":                               "пример.рф",
		"उदाहरण.example":                          "उदाहरण.example", // its vowel signs are no letters
		"ตัวอย่าง.example":                        "ตัวอย่าง.example",
		"*.example.com":                           "example.com",
		"a.example, *.b.example":                  "a.example|b.example",
		"2001:db8::1":                             "2001:db8::1",
		"# https://example.com/":                  "# https://example.com/",
		"":                                        "",
		// returned as typed, to be refused by name
		"*.com.*":                            "*.com.*",
		"example.*":                          "example.*",
		"10.0.0.0/99":                        "10.0.0.0/99",
		"192.0.2.7:443":                      "192.0.2.7:443",
		"my site.example":                    "my site.example",
		"see https://example.com/":           "see https://example.com/",
		"a.example, my":                      "a.example, my",
		"a.example, *b.example":              "a.example, *b.example",
		"a..рф":                              "a..рф",
		"vless://id@example.com:443?x=1#n":   "vless://id@example.com:443?x=1#n",
		"https://":                           "https://",
		"https://lists.example/ru.SRS?raw=1": "https://lists.example/ru.SRS?raw=1",
		"lists.example/ru.txt":               "lists.example/ru.txt",
		", ;":                                ", ;",
	} {
		if got := strings.Join(TypedEntries(in), "|"); got != want {
			t.Errorf("%q read as %q, want %q", in, got, want)
		}
	}
}
