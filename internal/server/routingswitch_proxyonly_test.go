package server

import (
	"context"
	"testing"

	"wayhop/internal/platform"
)

func TestRoutingSwitchViewSaysWhenDevicesAreNotRouted(t *testing.T) {
	s := bindTestServer(t, feedProfile(), "")
	cases := []struct {
		name    string
		plat    platform.Platform
		mode    string
		gateway bool
		demo    bool
		want    bool
	}{
		{"OpenWrt, auto without the gateway setting is mixed", platform.OpenWrt, "", false, false, true},
		{"OpenWrt, mixed chosen", platform.OpenWrt, "mixed", false, false, true},
		{"OpenWrt, auto with the gateway setting is tun", platform.OpenWrt, "", true, false, false},
		{"OpenWrt, hybrid", platform.OpenWrt, "hybrid", false, false, false},
		{"KeeneticOS mixed is the router's own routing", platform.Keenetic, "mixed", false, false, false},
		{"the demo has no devices", platform.OpenWrt, "mixed", false, true, false},
	}
	for _, c := range cases {
		plat := c.plat
		s.platformOf = func() platform.Platform { return plat }
		s.cfg.RoutingMode, s.cfg.Gateway, s.cfg.Demo = c.mode, c.gateway, c.demo
		if got := s.routingSwitchView().ProxyOnly; got != c.want {
			t.Errorf("%s: proxy_only = %v, want %v", c.name, got, c.want)
		}
	}
	s.cfg.Demo = false
	keeneticRouteCases(t, s)
	// The way out it offers: fast needs a dnsmasq that fills the kernel's sets, hybrid does not.
	old := fastDNSVersion
	defer func() { fastDNSVersion = old }()
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.cfg.Demo = false
	for _, c := range []struct{ mode, dnsmasq, want string }{
		{"mixed", "Compile time options: IPv6 nftset auth", "fast"},
		{"mixed", "Compile time options: no-nftset", "hybrid"},
		{"fast", "Compile time options: IPv6 nftset auth", ""},
	} {
		fastDNSVersion = func(context.Context) (string, error) { return c.dnsmasq, nil }
		s.fastDNS.nftset = 0
		s.cfg.RoutingMode = c.mode
		if got := s.routingSwitchView().SuggestMode; got != c.want {
			t.Errorf("mode %s, %s: suggested %q, want %q", c.mode, c.dnsmasq, got, c.want)
		}
	}
}
