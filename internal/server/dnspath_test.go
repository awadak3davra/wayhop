package server

import (
	"strings"
	"testing"

	"wayhop/internal/model"
)

// A DoH path that is no URL path was stored and the resolver then asked a URL its server cannot
// answer; a new or changed one is refused, a stored one stays editable.
func TestDNSServerPathProblem(t *testing.T) {
	plane := func(path string) *model.DNSSettings {
		return &model.DNSSettings{Servers: []model.DNSServer{{Tag: "a", Type: "https", Server: "1.1.1.1", Path: path}}}
	}
	for _, bad := range []string{"dns query", "dns-query", "/dns query"} {
		if msg := dnsServerPathProblem(plane("/dns-query"), plane(bad)); !strings.Contains(msg, "the DoH path") {
			t.Errorf("%q: got %q, want a refusal", bad, msg)
		}
		if msg := dnsServerPathProblem(nil, plane(bad)); msg == "" {
			t.Errorf("%q on a new plane: not refused", bad)
		}
		if msg := dnsServerPathProblem(plane(bad), plane(bad)); msg != "" {
			t.Errorf("%q stored and unchanged: refused with %q", bad, msg)
		}
	}
	for _, good := range []string{"", "/dns-query", "/resolve?ct=1", "/abc/def"} {
		if msg := dnsServerPathProblem(plane("/dns-query"), plane(good)); msg != "" {
			t.Errorf("%q: refused with %q", good, msg)
		}
	}
	if dnsServerPathProblem(plane("/x"), nil) != "" {
		t.Error("a nil plane was refused")
	}
}
