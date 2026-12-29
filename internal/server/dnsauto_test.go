package server

import (
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/dnscheck"
	"wayhop/internal/health"
	"wayhop/internal/model"
)

func dnsAutoSamples(at time.Time, rows ...map[string]int) []dnsAutoSample {
	out := make([]dnsAutoSample, len(rows))
	for i, ms := range rows {
		proto := map[string]string{}
		for id := range ms {
			proto[id] = "doh"
		}
		out[i] = dnsAutoSample{At: at.Add(time.Duration(i) * time.Hour), Via: model.OutboundDirect, Ms: ms, Proto: proto}
	}
	return out
}

func TestDNSAutoPickMargin(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name    string
		samples []dnsAutoSample
		cands   []string
		want    string
	}{
		{"clear win", dnsAutoSamples(now, map[string]int{"cur": 100, "a": 40}, map[string]int{"cur": 95, "a": 38}, map[string]int{"cur": 110, "a": 45}), []string{"a"}, "a"},
		{"under 20 percent", dnsAutoSamples(now, map[string]int{"cur": 100, "a": 85}, map[string]int{"cur": 100, "a": 85}, map[string]int{"cur": 100, "a": 85}), []string{"a"}, ""},
		{"slower once", dnsAutoSamples(now, map[string]int{"cur": 100, "a": 40}, map[string]int{"cur": 30, "a": 40}, map[string]int{"cur": 100, "a": 40}), []string{"a"}, ""},
		{"gap too small", dnsAutoSamples(now, map[string]int{"cur": 30, "a": 22}, map[string]int{"cur": 30, "a": 22}, map[string]int{"cur": 30, "a": 22}), []string{"a"}, ""},
		{"missed one answer", dnsAutoSamples(now, map[string]int{"cur": 100, "a": 40}, map[string]int{"cur": 100}, map[string]int{"cur": 100, "a": 40}), []string{"a"}, ""},
		{"too few measures", dnsAutoSamples(now, map[string]int{"cur": 100, "a": 40}, map[string]int{"cur": 100, "a": 40}), []string{"a"}, ""},
		{"current failing", dnsAutoSamples(now, map[string]int{"a": 60}, map[string]int{"a": 70}, map[string]int{"a": 65}), []string{"a"}, "a"},
		{"fastest winner", dnsAutoSamples(now, map[string]int{"cur": 100, "a": 50, "b": 30}, map[string]int{"cur": 100, "a": 50, "b": 30}, map[string]int{"cur": 100, "a": 50, "b": 30}), []string{"a", "b"}, "b"},
		{"not a candidate", dnsAutoSamples(now, map[string]int{"cur": 100, "x": 10}, map[string]int{"cur": 100, "x": 10}, map[string]int{"cur": 100, "x": 10}), []string{"a"}, ""},
	}
	for _, c := range cases {
		got, _, _, ok := dnsAutoPick(c.samples, "cur", c.cands)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("%s: pick = %q ok=%v, want %q", c.name, got, ok, c.want)
		}
	}
	_, cur, win, _ := dnsAutoPick(dnsAutoSamples(now, map[string]int{"cur": 100, "a": 40}, map[string]int{"cur": 90, "a": 36}, map[string]int{"cur": 95, "a": 38}), "cur", []string{"a"})
	if cur != 95 || win != 38 {
		t.Errorf("medians = %d / %d, want 95 / 38", cur, win)
	}
}

func TestDNSAutoCandidatesEncryptedOnly(t *testing.T) {
	cur, ok := dnsAutoEntry(&model.DNSServer{Tag: "fast_cloudflare", Type: "tls", Server: "1.1.1.1"}, dnscheck.FastCatalog)
	if !ok || cur.ID != "cloudflare" {
		t.Fatalf("entry = %+v %v", cur, ok)
	}
	for _, c := range dnsAutoCandidates(dnscheck.FastCatalog, cur) {
		if c.ID == cur.ID || c.Filter != cur.Filter || (!c.DoT && c.DoHPath == "") {
			t.Errorf("candidate %+v breaks the rule", c)
		}
	}
	// A plain server at a quick-list address, and an address off the list, are not the quick list.
	if _, ok := dnsAutoEntry(&model.DNSServer{Tag: "p", Type: "udp", Server: "1.1.1.1"}, dnscheck.FastCatalog); ok {
		t.Error("a plain resolver was taken as a quick-list one")
	}
	if _, ok := dnsAutoEntry(&model.DNSServer{Tag: "mine", Type: "https", Server: "10.0.0.53"}, dnscheck.FastCatalog); ok {
		t.Error("the user's own resolver was taken as a quick-list one")
	}
	fam, _ := dnsAutoEntry(&model.DNSServer{Tag: "f", Type: "https", Server: "1.1.1.3"}, dnscheck.FastCatalog)
	for _, c := range dnsAutoCandidates(dnscheck.FastCatalog, fam) {
		if c.Filter != "family" {
			t.Errorf("a family resolver may be swapped for %s (%s)", c.ID, c.Filter)
		}
	}
}

// newDNSAutoServer is a router-like server with cloudflare (DoT, direct) as the default resolver and
// the auto switch on, its config on disk in a temp dir.
func newDNSAutoServer(t *testing.T) (*Server, *time.Time) {
	t.Helper()
	prof := model.Profile{DNS: &model.DNSSettings{
		Enabled: true,
		Servers: []model.DNSServer{
			{Tag: "plain", Type: "udp", Server: "192.168.50.1", Enabled: true},
			{Tag: "fast_cloudflare", Type: "tls", Server: "1.1.1.1", SNI: "one.one.one.one", Enabled: true},
		},
		Final: "fast_cloudflare",
	}}
	s := newDNSFastTestServer(t, prof)
	cfg, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DNSAutoFastest = &config.DNSAutoFastest{Enabled: true}
	s.cfg = cfg
	s.dnsFastMeasureOf = func(_ context.Context, _ dnscheck.FastNet, _ dnscheck.Path, _ []dnscheck.FastEntry, _ dnscheck.FastOptions) []dnscheck.FastResult {
		return nil
	}
	dnsAutoApplied(s) // the saved DNS plane is the applied one: nothing waits for Apply
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	s.dnsAuto.now = func() time.Time { return now }
	return s, &now
}

// dnsAutoApplied makes the saved profile the committed (applied) one, as an Apply would.
func dnsAutoApplied(s *Server) {
	s.applyState.mu.Lock()
	s.stateLocked().Committed = &appliedRevision{Rev: "applied", Desired: &appliedDesired{Profile: s.store.Profile()}}
	s.applyState.mu.Unlock()
}

// dnsAutoMeasure feeds one finished measurement through the direct path: google and cloudflare as given
// (0 = no answer), Quad9 unfiltered always at 70 ms.
func dnsAutoMeasure(s *Server, google, cloudflare int) {
	results := []dnscheck.FastResult{{ID: "quad9-plain", Alive: true, Best: "dot", Ms: 70}}
	if google > 0 {
		results = append(results, dnscheck.FastResult{ID: "google", Alive: true, Best: "doh", Ms: google})
	} else {
		results = append(results, dnscheck.FastResult{ID: "google"})
	}
	if cloudflare > 0 {
		results = append(results, dnscheck.FastResult{ID: "cloudflare", Alive: true, Best: "dot", Ms: cloudflare})
	} else {
		results = append(results, dnscheck.FastResult{ID: "cloudflare"})
	}
	s.dnsAutoNote(model.OutboundDirect, &dnscheck.FastReport{Via: model.OutboundDirect, Path: dnscheck.Path{Label: "Provider"}, Results: results})
}

func TestDNSAutoSwitchStagesOnceADay(t *testing.T) {
	s, now := newDNSAutoServer(t)
	for i := 0; i < 3; i++ {
		dnsAutoMeasure(s, 38, 95)
	}
	s.dnsAutoTick()
	dns := s.store.Profile().DNS
	if dns.Final != "fast_google" {
		t.Fatalf("final = %q, want the staged fast_google", dns.Final)
	}
	var staged *model.DNSServer
	for i := range dns.Servers {
		if dns.Servers[i].Tag == "fast_cloudflare" {
			t.Error("the replaced fast_ server stayed")
		}
		if dns.Servers[i].Tag == "fast_google" {
			staged = &dns.Servers[i]
		}
	}
	if staged == nil || staged.Type != "https" || staged.Server != "8.8.8.8" || staged.Path != "/dns-query" || staged.SNI != "dns.google" {
		t.Fatalf("staged server = %+v", staged)
	}
	if dns.Servers[0].Tag != "plain" {
		t.Error("the user's other server was touched")
	}
	v := s.dnsAutoState()
	if v.Decision == nil || v.Decision.Outcome != dnsAutoSwitched || v.Decision.To != "Google" || v.Decision.FromMs != 95 || v.Decision.ToMs != 38 {
		t.Fatalf("decision = %+v", v.Decision)
	}
	a := s.config().DNSAutoFastest
	if a == nil || a.LastToID != "google" || a.LastSwitchAt.IsZero() {
		t.Fatalf("persisted switch = %+v", a)
	}

	// Later the same day: google is now the default and Quad9 unfiltered would win, but one a day.
	*now = now.Add(3 * time.Hour)
	for i := 0; i < 3; i++ {
		s.dnsAutoNote(model.OutboundDirect, &dnscheck.FastReport{Results: []dnscheck.FastResult{
			{ID: "google", Alive: true, Ms: 200}, {ID: "quad9-plain", Alive: true, Ms: 20, Best: "dot"}}})
	}
	s.dnsAutoTick()
	if got := s.store.Profile().DNS.Final; got != "fast_google" {
		t.Fatalf("switched twice in a day: final = %q", got)
	}
	// A restart forgets the RAM decision; the switch on disk still holds it to one a day.
	s.dnsAuto.mu.Lock()
	s.dnsAuto.decided, s.dnsAuto.last = time.Time{}, nil
	s.dnsAuto.mu.Unlock()
	s.dnsAutoTick()
	if got := s.store.Profile().DNS.Final; got != "fast_google" {
		t.Fatalf("switched again after a restart: final = %q", got)
	}
	if d := s.dnsAutoState().Decision; d == nil || d.Outcome != dnsAutoHeld {
		t.Fatalf("decision after restart = %+v, want held", d)
	}
	if !s.dnsAutoState().WaitsApply {
		t.Fatal("the staged switch does not say it waits for Apply")
	}
	// A day later, not applied yet: it waits rather than stacking another switch.
	*now = now.Add(25 * time.Hour)
	for i := 0; i < 3; i++ {
		s.dnsAutoNote(model.OutboundDirect, &dnscheck.FastReport{Results: []dnscheck.FastResult{
			{ID: "google", Alive: true, Ms: 200}, {ID: "quad9-plain", Alive: true, Ms: 20, Best: "dot"}}})
	}
	s.dnsAutoTick()
	if d := s.dnsAutoState().Decision; s.store.Profile().DNS.Final != "fast_google" || d == nil || d.Reason != "DNS changes wait in Review & Apply" {
		t.Fatalf("stacked a switch over an unapplied one: decision %+v", d)
	}
	// Applied; the next day it may switch again.
	dnsAutoApplied(s)
	*now = now.Add(25 * time.Hour)
	for i := 0; i < 3; i++ {
		s.dnsAutoNote(model.OutboundDirect, &dnscheck.FastReport{Results: []dnscheck.FastResult{
			{ID: "google", Alive: true, Ms: 200}, {ID: "quad9-plain", Alive: true, Ms: 20, Best: "dot"}}})
	}
	s.dnsAutoTick()
	if got := s.store.Profile().DNS.Final; got != "fast_quad9_plain" {
		t.Fatalf("final = %q, want fast_quad9_plain a day later", got)
	}
}

// The last switch is on disk, so one dated by a clock that stood ahead outlives the restart after it.
func TestDNSAutoSwitchDatedByAClockAhead(t *testing.T) {
	for ahead, want := range map[time.Duration]string{2 * time.Hour: "fast_cloudflare", 3 * 365 * 24 * time.Hour: "fast_google"} {
		s, now := newDNSAutoServer(t)
		s.cfg.DNSAutoFastest.LastSwitchAt = now.Add(ahead)
		for i := 0; i < 3; i++ {
			dnsAutoMeasure(s, 38, 95)
		}
		s.dnsAutoTick()
		if got := s.store.Profile().DNS.Final; got != want {
			t.Errorf("the last switch %v ahead: final = %q, want %q", ahead, got, want)
		}
	}
}

func TestDNSAutoKeepsWithoutClearWinner(t *testing.T) {
	s, _ := newDNSAutoServer(t)
	for i := 0; i < 3; i++ {
		dnsAutoMeasure(s, 70, 75) // under 10% faster: not a clear win
	}
	s.dnsAutoTick()
	if got := s.store.Profile().DNS.Final; got != "fast_cloudflare" {
		t.Fatalf("final = %q", got)
	}
	d := s.dnsAutoState().Decision
	if d == nil || d.Outcome != dnsAutoKept || d.From != "Cloudflare" || !strings.Contains(d.Reason, "no clear winner") {
		t.Fatalf("decision = %+v", d)
	}
}

func TestDNSAutoHoldsDuringTestApplyAndPendingDNS(t *testing.T) {
	s, _ := newDNSAutoServer(t)
	for i := 0; i < 3; i++ {
		dnsAutoMeasure(s, 38, 95)
	}
	// A Safe Test window.
	s.applyState.mu.Lock()
	s.stateLocked().Live = &appliedRevision{Rev: "test"}
	s.applyState.mu.Unlock()
	s.dnsAutoTick()
	if s.store.Profile().DNS.Final != "fast_cloudflare" || s.dnsAutoState().Decision != nil {
		t.Fatal("switched or decided during a Safe Test")
	}
	s.applyState.mu.Lock()
	s.stateLocked().Live = nil
	s.applyState.mu.Unlock()
	// An Apply.
	s.applyInProgress.Store(true)
	s.dnsAutoTick()
	if s.store.Profile().DNS.Final != "fast_cloudflare" || s.dnsAutoState().Decision != nil {
		t.Fatal("switched or decided during an Apply")
	}
	s.applyInProgress.Store(false)
	// Other DNS changes waiting for Apply: the applied plane differs from the saved one.
	applied := s.store.Profile()
	applied.DNS = &model.DNSSettings{Enabled: true, Servers: []model.DNSServer{{Tag: "plain", Type: "udp", Server: "192.168.50.1", Enabled: true}}}
	s.applyState.mu.Lock()
	s.stateLocked().Committed = &appliedRevision{Rev: "c", Desired: &appliedDesired{Profile: applied}}
	s.applyState.mu.Unlock()
	s.dnsAutoTick()
	if s.store.Profile().DNS.Final != "fast_cloudflare" {
		t.Fatal("switched over pending DNS changes")
	}
	if d := s.dnsAutoState().Decision; d == nil || d.Outcome != dnsAutoHeld {
		t.Fatalf("decision = %+v, want held", d)
	}
	// Off: nothing at all.
	s2, _ := newDNSAutoServer(t)
	s2.cfg.DNSAutoFastest.Enabled = false
	for i := 0; i < 3; i++ {
		dnsAutoMeasure(s2, 38, 95)
	}
	s2.dnsAutoTick()
	if s2.store.Profile().DNS.Final != "fast_cloudflare" || s2.dnsAutoState().Decision != nil {
		t.Fatal("acted while switched off")
	}
}

func TestDNSAutoFailStreakEventOncePerStreak(t *testing.T) {
	s, _ := newDNSAutoServer(t)
	count := func() int {
		n := 0
		for _, e := range s.monitor.Events(0) {
			if e.Kind == health.EventDNSResolverFail {
				n++
				if e.Name != "Cloudflare" || !strings.Contains(e.Detail, "did not answer 3 measurements") {
					t.Errorf("event = %+v", e)
				}
			}
		}
		return n
	}
	dnsAutoMeasure(s, 38, 0)
	dnsAutoMeasure(s, 38, 0)
	if count() != 0 {
		t.Fatal("told after two failures")
	}
	dnsAutoMeasure(s, 38, 0)
	dnsAutoMeasure(s, 38, 0)
	dnsAutoMeasure(s, 38, 0)
	if count() != 1 {
		t.Fatalf("events = %d, want one for the streak", count())
	}
	// Nothing answered at all: the path, not the resolver; the streak neither grows nor ends.
	s.dnsAutoNote(model.OutboundDirect, &dnscheck.FastReport{Results: []dnscheck.FastResult{{ID: "cloudflare"}}})
	if count() != 1 {
		t.Fatal("a dead path was told as the resolver failing")
	}
	// It answers: the streak ends, and a new one is told again.
	dnsAutoMeasure(s, 38, 50)
	for i := 0; i < 3; i++ {
		dnsAutoMeasure(s, 38, 0)
	}
	if count() != 2 {
		t.Fatalf("events = %d, want two streaks told", count())
	}
	// A measurement through another way out does not count.
	s3, _ := newDNSAutoServer(t)
	for i := 0; i < 4; i++ {
		s3.dnsAutoNote("vpn1", &dnscheck.FastReport{Results: []dnscheck.FastResult{{ID: "cloudflare"}, {ID: "google", Alive: true, Ms: 20}}})
	}
	for _, e := range s3.monitor.Events(0) {
		if e.Kind == health.EventDNSResolverFail {
			t.Fatal("a measurement through another way out was counted")
		}
	}
}

// With the switch off the watch still runs: a measurement is launched every dnsAutoMeasureEvery, so a
// dead default resolver reaches the event log, and nothing is ever decided or staged.
func TestDNSAutoWatchWithoutTheSwitch(t *testing.T) {
	s, now := newDNSAutoServer(t)
	s.cfg.DNSAutoFastest = nil // never turned on
	var measured atomic.Int32
	s.dnsFastMeasureOf = func(_ context.Context, _ dnscheck.FastNet, _ dnscheck.Path, _ []dnscheck.FastEntry, _ dnscheck.FastOptions) []dnscheck.FastResult {
		measured.Add(1)
		return nil
	}
	s.dnsAutoTick()
	deadline := time.Now().Add(5 * time.Second)
	for measured.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if measured.Load() == 0 {
		t.Fatal("no background measurement with the switch off")
	}
	for range 3 {
		dnsAutoMeasure(s, 40, 0) // cloudflare (the default) silent, the others answer
		*now = now.Add(7 * time.Hour)
	}
	if got := s.dnsAutoState(); got.Decision != nil && got.Decision.Outcome == dnsAutoSwitched {
		t.Fatalf("switched with the switch off: %+v", got.Decision)
	}
	if s.store.Profile().DNS.Final != "fast_cloudflare" {
		t.Fatalf("the default resolver changed: %q", s.store.Profile().DNS.Final)
	}
	found := false
	for _, e := range s.monitor.Events(0) {
		if e.Kind == health.EventDNSResolverFail {
			found = true
		}
	}
	if !found {
		t.Fatal("three failures in a row with the switch off did not reach the event log")
	}
}

// A default resolver behind a proxy connection cannot be measured on its way out: the card says why,
// naming that connection, instead of showing an idle watch (seen on the test router, 08.12).
func TestDNSAutoStateNamesAnUnmeasurableWayOut(t *testing.T) {
	s, _ := newDNSAutoServer(t)
	prof := s.store.Profile()
	prof.Endpoints = append(prof.Endpoints, model.Endpoint{ID: "wg-lax", Name: "WG LAX", Protocol: "socks", Server: "203.0.113.5", Port: 1080, Enabled: true})
	for i := range prof.DNS.Servers {
		if prof.DNS.Servers[i].Tag == "fast_cloudflare" {
			prof.DNS.Servers[i].Detour = "wg-lax"
		}
	}
	if err := s.store.Replace(prof); err != nil {
		t.Fatalf("profile: %v", err)
	}
	v := s.dnsAutoState()
	if v.UnavailableVia != "WG LAX" || !strings.Contains(v.Unavailable, "cannot measure") {
		t.Fatalf("state %+v", v)
	}
}
