package server

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// keeneticRouteCases: on KeeneticOS mixed carries what the router's own routes can say, and nothing else.
func keeneticRouteCases(t *testing.T, s *Server) {
	t.Helper()
	s.platformOf = func() platform.Platform { return platform.Keenetic }
	wg, px := opusD22WireGuardEndpoint("wg"), keeneticVLESS("nl")
	list := func(out string, entries ...string) model.RoutingList {
		return model.RoutingList{ID: "l", Name: "L", Enabled: true, Outbound: out, Manual: entries}
	}
	scoped := list("wg", "198.51.100.0/24")
	scoped.ScopeMode, scoped.ScopeGroups = "only", []string{"kids"}
	off := list("wg", "example.com")
	off.Enabled = false
	for _, c := range []struct {
		name string
		list model.RoutingList
		want bool
	}{
		{"addresses into a tunnel of the router's own", list("wg", "198.51.100.0/24"), false},
		{"a site name", list("wg", "example.com"), true},
		{"chosen devices", scoped, true},
		{"addresses into a proxy", list("nl", "198.51.100.0/24"), true},
		{"a site name past the VPN", list("direct", "example.com"), false},
		{"switched off", off, false},
	} {
		p := model.Profile{Endpoints: []model.Endpoint{wg, px}, RoutingLists: []model.RoutingList{c.list},
			DeviceGroups: []model.DeviceGroup{{ID: "kids", Name: "Kids"}}}
		if err := s.store.Replace(p); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"", "mixed", "tun", "hybrid"} {
			s.cfg.RoutingMode, s.cfg.Gateway = mode, false
			v := s.routingSwitchView()
			if v.MixedMisses != c.want || v.ProxyOnly != (c.want && mode != "hybrid") || (v.SuggestMode == "hybrid") != v.ProxyOnly || v.SuggestCore {
				t.Errorf("%s, mode %q: %+v, want misses %v", c.name, mode, v, c.want)
			}
			review := s.keeneticModeReview(s.config(), &p)
			if len(review) > 0 && (review[0].Fix == nil || review[0].Fix.Action != fixRoutingMode || review[0].Fix.ID != "hybrid") {
				t.Errorf("%s, mode %q: the way out is no button: %+v", c.name, mode, review[0])
			}
			if got := len(review) > 0; got != v.ProxyOnly {
				t.Errorf("%s, mode %q: Review says %v, the page %v", c.name, mode, got, v.ProxyOnly)
			}
		}
	}
}

// A list of names needs dnsmasq: missing refuses the Apply with the list's name, one the router's DNS does
// not go through is a question, and a refusal under a kill switch.
func TestKeeneticReviewOfNamesWithoutDnsmasq(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	present := keeneticKernelPBRPresent
	defer func() { keeneticKernelPBRPresent = present }()
	keeneticKernelPBRPresent = func() bool { return true }
	s := bindTestServer(t, feedProfile(), "")
	s.platformOf = func() platform.Platform { return platform.Keenetic }
	probe := keeneticResolverProbe
	defer func() { keeneticResolverProbe = probe }()
	p := model.Profile{Endpoints: []model.Endpoint{opusD22WireGuardEndpoint("wg")},
		Groups: []model.Group{{ID: "ks", Name: "ks", Type: model.GroupFallback, Members: []string{"wg"}, KillSwitch: true}},
		RoutingLists: []model.RoutingList{
			{ID: "a", Name: "Names", Enabled: true, Outbound: "wg", Manual: []string{"example.com", "198.51.100.1"}},
			{ID: "b", Name: "Held", Enabled: true, Outbound: "ks", Manual: []string{"example.org"}},
			{ID: "c", Name: "Addresses", Enabled: true, Outbound: "wg", Manual: []string{"198.51.100.0/24"}},
			{ID: "d", Name: "Off", Outbound: "wg", Manual: []string{"example.net"}}}}
	ask := func(mode, resolver string) []string {
		keeneticResolverProbe = func(*Server) string { return resolver }
		var got []string
		for _, f := range s.keeneticNamesReview(config.Config{RoutingMode: mode}, &p) {
			code, _, _, _ := findingTemplate(f)
			got = append(got, code+" "+f.Item+" "+f.Blocks)
		}
		return got
	}
	missing := []string{"KEENETIC_NAMES_NO_DNSMASQ Names " + platform.BlocksApply, "KEENETIC_NAMES_NO_DNSMASQ Held " + platform.BlocksApply}
	check := func(mode, resolver string, want []string) {
		t.Helper()
		if got := ask(mode, resolver); !slices.Equal(got, want) {
			t.Errorf("%s, %q: %q, want %q", mode, resolver, got, want)
		}
	}
	check("hybrid", "", missing)
	check("fast", "", missing)
	check("mixed", "", nil)
	for _, name := range []string{"dnsmasq", "dnsmasq.exe"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	check("hybrid", "", nil)
	check("hybrid", keeneticResolverUnknown, nil)
	check("fast", "ndnproxy owns LAN DNS, not Entware dnsmasq", nil)
	check("hybrid", "ndnproxy owns LAN DNS, not Entware dnsmasq",
		[]string{"KEENETIC_NAMES_PAST_DNSMASQ Names " + platform.BlocksFeature, "KEENETIC_NAMES_PAST_DNSMASQ Held " + platform.BlocksApply})
}
