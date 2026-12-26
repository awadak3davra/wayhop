package generator

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// The TUN's redirect took the home network's DNS and nobody answered it. The router's addresses and dnsmasq
// stay out, and a device's own resolver is answered by the router's. The form is the same for every core:
// a config written for a newer one still starts the older one a firmware upgrade put back.
func TestTheRouterKeepsItsDNS(t *testing.T) {
	p := &model.Profile{RoutingLists: []model.RoutingList{{ID: "l", Name: "l", Enabled: true, Outbound: "vpn",
		Manual: []string{"10.44.0.0/16", "198.51.100.0/24"}}}, Endpoints: []model.Endpoint{{ID: "vpn", Name: "vpn", Enabled: true,
		Protocol: model.ProtoSOCKS, Engine: model.EngineSingBox, Server: "vpn.example.net", Port: 1080}}}
	gen := func(o Options) (tun map[string]any, rules []map[string]any) {
		t.Helper()
		res, err := Generate(p, o)
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range res.Config["inbounds"].([]map[string]any) {
			if in["type"] == "tun" {
				tun = in
			}
		}
		return tun, res.Config["route"].(map[string]any)["rules"].([]map[string]any)
	}
	for _, hybrid := range []bool{true, false} {
		base := Options{TunEnabled: true, TunAddr: "172.30.9.1/30", Hybrid: hybrid, RouterDNS: true}
		if hybrid {
			base.KernelExcludeV4 = []string{"203.0.113.0/24"}
		}
		for _, v := range []string{"", "1.12.22", "1.13.21", "1.14.3"} {
			o := base
			o.CoreVersion = v
			tun, rules := gen(o)
			ex := tun["route_exclude_address"].([]string)
			has := func(a string) bool {
				return slices.ContainsFunc(ex, func(c string) bool { return netip.MustParsePrefix(c).Contains(netip.MustParseAddr(a)) })
			}
			if tun["dns_mode"] != nil || !reflect.DeepEqual(tun["exclude_uid"], []int{453}) || has("203.0.113.9") != hybrid {
				t.Fatalf("%q hybrid %v: %v", v, hybrid, tun)
			}
			for a, want := range map[string]bool{"192.168.77.1": true, "10.0.0.1": true, "172.16.0.1": true, "fe80::1": true, "fd00::1": true,
				"10.44.3.4": false, "172.30.9.2": false, "198.51.100.7": false} {
				if has(a) != want {
					t.Errorf("%q hybrid %v: %s left out of the TUN = %v, want %v", v, hybrid, a, has(a), want)
				}
			}
			r := rules[0]
			if !strings.HasPrefix(r["ip_cidr"].([]string)[0], "172.30.9.2/32") || r["override_address"] != "127.0.0.1" || r["outbound"] != "direct" ||
				(len(r["ip_cidr"].([]string)) == 2) == hybrid {
				t.Errorf("%q hybrid %v: first rule %v", v, hybrid, r)
			}
		}
	}
}

// A private network may be behind the default exit, and a blocked default covers it: the redirect keeps
// those, and the rule alone answers the questions. 1.14 would not get to the rule, so there the redirect
// of port 53 is off.
func TestAPrivateNetworkBehindTheDefaultExitStaysInTheTUN(t *testing.T) {
	for _, c := range [][3]string{{"vpn", "1.13.21", ""}, {model.OutboundBlock, "1.13.21", ""}, {"vpn", "1.14.3", "disabled"}, {model.OutboundBlock, "1.14.3", "disabled"}} {
		final := c[0]
		p := &model.Profile{Rules: []model.Rule{{ID: "d", Default: true, Outbound: final}}, Endpoints: []model.Endpoint{{ID: "vpn", Name: "vpn", Enabled: true,
			Protocol: model.ProtoSOCKS, Engine: model.EngineSingBox, Server: "203.0.113.9", Port: 1080}}}
		res, err := Generate(p, Options{TunEnabled: true, RouterDNS: true, CoreVersion: c[1]})
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range res.Config["inbounds"].([]map[string]any) {
			if in["type"] == "tun" && (in["route_exclude_address"] != nil || !reflect.DeepEqual(in["exclude_uid"], []int{453}) ||
				(c[2] == "") != (in["dns_mode"] == nil) || c[2] != "" && in["dns_mode"] != c[2]) {
				t.Errorf("default %s, core %s: %v", final, c[1], in)
			}
		}
		r := res.Config["route"].(map[string]any)["rules"].([]map[string]any)[0]
		if r["override_address"] != "127.0.0.1" {
			t.Errorf("default %s: first rule %v", final, r)
		}
	}
}
