package server

import (
	"strconv"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// On OpenWrt, "Intercept clients' DNS", "Break hardcoded encrypted resolvers" and "Answer clients
// through these encrypted resolvers" change nothing for a device, so the review says so before the
// Apply instead of letting it report "Applied & saved".
func dnsPlaneIDs(t *testing.T, p platform.Platform, mode, dhcp string) []string {
	t.Helper()
	s := opshandlers_server(t)
	s.cfg.Demo = false
	s.platformOf = func() platform.Platform { return p }
	s.dnsRunnerOf = func(name string, args ...string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "show dhcp") {
			return dhcp, nil
		}
		return "", nil
	}
	c := *config.Default()
	c.RoutingMode = mode
	prof := model.Profile{DNS: &model.DNSSettings{Enabled: true, ServeClients: true, Intercept: true, InterceptRejectEncrypted: true}}
	var ids []string
	for _, f := range s.dnsPlaneFindings(c, prof) {
		ids = append(ids, f.ID)
		if _, title, detail, remedy := findingTemplate(f); title == "" || detail == "" || remedy == "" {
			t.Errorf("%s has no words", f.ID)
		}
	}
	return ids
}

func TestDNSPlaneFindingsNameWhatTheRouterDoesNotCarry(t *testing.T) {
	const dhcp = "dhcp.@dnsmasq[0]=dnsmasq\ndhcp.@dnsmasq[0].port='53'\n"
	if got := strings.Join(dnsPlaneIDs(t, platform.OpenWrt, "fast", dhcp), " "); got !=
		"dns.intercept.not_installed dns.serve_clients.not_wired" {
		t.Fatalf("OpenWrt fast: %q", got)
	}
	// KeeneticOS fast renders the redirect into its kernel plane, which a profile without lists does not
	// build: this fixture has none, so interception is not installed (OPUS-D19; the with-zones case is
	// what the plane's own tests cover).
	if got := strings.Join(dnsPlaneIDs(t, platform.Keenetic, "fast", ""), " "); got != "dns.intercept.not_installed" {
		t.Fatalf("KeeneticOS fast without lists: %q", got)
	}
	if got := strings.Join(dnsPlaneIDs(t, platform.Keenetic, "tun", ""), " "); got != "dns.intercept.not_installed" {
		t.Fatalf("KeeneticOS tun: %q", got)
	}

	// dnsmasq already forwards to WayHop's resolver, as the remedy asks: devices reach it.
	port := config.Default().Ports.DNS
	forwarded := dhcp + "dhcp.@dnsmasq[0].server='127.0.0.1#" + strconv.Itoa(port) + "'\n"
	if got := strings.Join(dnsPlaneIDs(t, platform.OpenWrt, "fast", forwarded), " "); got != "dns.intercept.not_installed" {
		t.Fatalf("OpenWrt forwarding to WayHop: %q", got)
	}

	// It forwards to another server as well: part of the names, kill-switched ones included, passes WayHop by.
	for _, more := range []string{"'9.9.9.9'", "'127.0.0.1#5053'"} {
		both := strings.TrimSuffix(forwarded, "\n") + " " + more + "\n"
		if got := strings.Join(dnsPlaneIDs(t, platform.OpenWrt, "fast", both), " "); got !=
			"dns.intercept.not_installed dns.serve_clients.other_upstreams" {
			t.Fatalf("OpenWrt forwarding to WayHop and %s: %q", more, got)
		}
	}
	// A server for one domain only is the operator's split DNS.
	split := strings.TrimSuffix(forwarded, "\n") + " '/corp.example/192.0.2.53'\n"
	if got := strings.Join(dnsPlaneIDs(t, platform.OpenWrt, "fast", split), " "); got != "dns.intercept.not_installed" {
		t.Fatalf("OpenWrt with split DNS: %q", got)
	}
}

// "Ignore resolv file" left off: dnsmasq asks the WAN's servers next to WayHop.
func TestDnsmasqAlsoAsksTheWANsServers(t *testing.T) {
	ask := func(noresolv string) []string {
		return dnsmasqAlsoAsks(func(name string, args ...string) (string, error) {
			if strings.Contains(strings.Join(args, " "), "show dhcp") {
				return "dhcp.@dnsmasq[0]=dnsmasq\ndhcp.@dnsmasq[0].server='127.0.0.1#5353'\n" + noresolv, nil
			}
			if strings.Contains(strings.Join(args, " "), "resolv.conf") {
				return "# Interface wan\nnameserver 192.0.2.1\nnameserver 192.0.2.2\n", nil
			}
			return "", nil
		}, 5353)
	}
	if got := strings.Join(ask(""), " "); got != "192.0.2.1 192.0.2.2" {
		t.Fatalf("the WAN's servers: %q", got)
	}
	if got := ask("dhcp.@dnsmasq[0].noresolv='1'\n"); len(got) != 0 {
		t.Fatalf("with the resolv file ignored: %q", got)
	}
}
