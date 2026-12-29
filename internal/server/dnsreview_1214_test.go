package server

import (
	"testing"

	"wayhop/internal/model"
)

// The default resolver in force is the user's own ("mine"); a quick-list server sits before it but is
// switched off. The auto switch must leave the user's own resolver alone.
func TestDNSReview_AutoSwitchTakesDisabledServerAsDefault(t *testing.T) {
	s, _ := newDNSAutoServer(t)
	prof := s.store.Profile()
	prof.DNS = &model.DNSSettings{
		Enabled: true,
		Servers: []model.DNSServer{
			{Tag: "fast_cloudflare", Type: "tls", Server: "1.1.1.1", SNI: "one.one.one.one", Enabled: false},
			{Tag: "mine", Type: "https", Server: "10.0.0.53", SNI: "dns.home", Enabled: true},
		},
	}
	if _, err := s.store.SetDNSIfGen(prof.DNS, s.store.Gen()); err != nil {
		t.Fatal(err)
	}
	dnsAutoApplied(s)
	if d := s.store.Profile().DNS.DefaultServer(false); d == nil || d.Tag != "mine" {
		t.Fatalf("precondition: default in force = %+v, want mine", d)
	}
	for i := 0; i < 3; i++ {
		dnsAutoMeasure(s, 38, 95)
	}
	s.dnsAutoTick()
	dns := s.store.Profile().DNS
	got := dns.DefaultServer(false)
	t.Logf("final=%q default in force now=%+v decision=%+v", dns.Final, got, s.dnsAutoState().Decision)
	if got == nil || got.Tag != "mine" {
		t.Fatalf("the auto switch replaced the user's own resolver: default is now %q (%s %s)", got.Tag, got.Type, got.Server)
	}
}

// Final names a switched-off quick-list server; the plane falls back to the first enabled one, the
// user's own resolver behind a tunnel. A staged switch copies the disabled server's detour (direct).
func TestDNSReview_AutoSwitchCopiesDisabledFinalDetour(t *testing.T) {
	s, _ := newDNSAutoServer(t)
	prof := s.store.Profile()
	prof.DNS = &model.DNSSettings{
		Enabled: true,
		Servers: []model.DNSServer{
			{Tag: "mine", Type: "https", Server: "10.0.0.53", SNI: "dns.home", Enabled: true},
			{Tag: "fast_cloudflare", Type: "tls", Server: "1.1.1.1", SNI: "one.one.one.one", Enabled: false},
		},
		Final: "fast_cloudflare",
	}
	if err := s.store.PutBack(prof); err != nil { // as an older version left it: no save takes this now
		t.Fatal(err)
	}
	dnsAutoApplied(s)
	if d := s.store.Profile().DNS.DefaultServer(false); d == nil || d.Tag != "mine" {
		t.Fatalf("precondition: default in force = %+v, want mine", d)
	}
	for i := 0; i < 3; i++ {
		dnsAutoMeasure(s, 38, 95)
	}
	s.dnsAutoTick()
	got := s.store.Profile().DNS.DefaultServer(false)
	if got == nil || got.Tag != "mine" {
		t.Fatalf("the auto switch replaced the user's own resolver: default is now %q (%s %s)", got.Tag, got.Type, got.Server)
	}
}
