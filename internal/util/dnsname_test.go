package util

import "testing"

func TestDNSName(t *testing.T) {
	for in, want := range map[string]string{
		"example.com": "example.com", " Example.COM. ": "example.com", ".Example.com": ".example.com",
		"Пример.рф": "xn--e1afmkfd.xn--p1ai", ".пример.рф": ".xn--e1afmkfd.xn--p1ai", "рф": "xn--p1ai", "www.КИНО.example.": "www.xn--h1adke.example",
		"bücher.example": "xn--bcher-kva.example", "例え.example": "xn--r8jz45g.example",
		"и\u0306од.example": "и\u0306од.example", // a letter and its mark apart
		"xn--p1ai":          "xn--p1ai", "_dmarc.example.com": "_dmarc.example.com", "192.0.2.1": "192.0.2.1", "": "", ".": "",
		"ex ample.рф": "ex ample.рф", "a..рф": "a..рф", "кино.рф/x": "кино.рф/x", "a\nb.рф": "a\nb.рф", "a.com\u2028b": "a.com\u2028b", "a\u200bb.рф": "a\u200bb.рф", "кино.рф:443": "кино.рф:443", "x@кино.рф": "x@кино.рф",
	} {
		if got := DNSName(in); got != want {
			t.Errorf("DNSName(%q) = %q, want %q", in, got, want)
		}
	}
	if a := testing.AllocsPerRun(100, func() { DNSName("www.example.com") }); a != 0 {
		t.Errorf("an ordinary name costs %v allocations: a feed has a hundred thousand", a)
	}
}
