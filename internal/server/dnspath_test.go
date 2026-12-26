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

// The tag "reject" means Block in the rules, so a new resolver cannot take it. One stored with it
// before the reservation keeps saving, and the model does not fail every Apply over it.
func TestDNSReservedTagProblem(t *testing.T) {
	plane := func(tags ...string) *model.DNSSettings {
		d := &model.DNSSettings{}
		for _, tag := range tags {
			d.Servers = append(d.Servers, model.DNSServer{Tag: tag, Type: "local"})
		}
		return d
	}
	if msg := dnsReservedTagProblem(plane("a"), plane("a", "reject")); !strings.Contains(msg, `"reject" is reserved`) {
		t.Errorf("a new resolver tagged reject: got %q, want a refusal", msg)
	}
	if msg := dnsReservedTagProblem(nil, plane("reject")); msg == "" {
		t.Error("a resolver tagged reject on a new plane was not refused")
	}
	if msg := dnsReservedTagProblem(plane("reject", "a"), plane("reject", "b")); msg != "" {
		t.Errorf("a plane that already stores it was refused: %q", msg)
	}
	if msg := dnsReservedTagProblem(plane("reject"), plane("a")); msg != "" {
		t.Errorf("removing it was refused: %q", msg)
	}
	if msg := dnsReservedTagProblem(plane("a"), nil); msg != "" {
		t.Errorf("clearing the plane was refused: %q", msg)
	}
}
