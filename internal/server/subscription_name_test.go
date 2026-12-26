package server

import (
	"strings"
	"testing"
)

func TestCleanSubNameDropsWhatHidesOrReorders(t *testing.T) {
	for in, want := range map[string]string{
		" My VPN ":              "My VPN",
		"a\nb\x00":              "ab",
		"pay\u202egnp\u2069":    "paygnp",
		"one\u2028two":          "onetwo",
		"سرور \u200fمن":         "سرور \u200fمن",
		strings.Repeat("я", 70): strings.Repeat("я", maxSubNameLen),
	} {
		if got := cleanSubName(in); got != want {
			t.Errorf("cleanSubName(%q) = %q, want %q", in, got, want)
		}
	}
}
