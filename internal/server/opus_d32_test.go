package server

import (
	"strconv"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// OPUS-D32: transitions of the OpenWrt core-free fast plane (85ce98c5, 645a32a3), walked through
// materialize with the openwrt_corefree_test.go fixture.

// serve_clients on -> off. With it on, Review's dns.serve_clients.not_wired tells the operator to point
// dnsmasq at 127.0.0.1#<port> and ignore the resolv file. Turning it off makes the plane core-free, so
// the Apply stops the core, and the core was the only listener on that port: the LAN's DNS goes dead.
// The fast DNS guard cannot see it: on a core-free target the executor runs the kernel step (and its
// guard) BEFORE the core step, while the outgoing core still answers. Review says nothing either.
func TestOpusD32ServeClientsOffStopsTheOnlyResolverDnsmasqForwardsTo(t *testing.T) {
	dns := func(serve bool) func(*config.Config, *model.Profile) {
		return func(_ *config.Config, p *model.Profile) {
			var keep []model.RoutingList
			for _, rl := range p.RoutingLists {
				if rl.Source == "" {
					keep = append(keep, rl)
				}
			}
			p.RoutingLists = keep
			p.DNS = &model.DNSSettings{
				Enabled: true, ServeClients: serve, Final: "secure",
				Servers: []model.DNSServer{
					{Tag: "secure", Type: "https", Server: "1.1.1.1", Detour: "awg", Enabled: true},
					{Tag: "local", Type: "local", Enabled: true},
				},
			}
		}
	}
	// With WayHop's own resolver switched off, serving clients is the core's job again (with it on,
	// the plane stays core-free and the resolver answers the port, as the second fixture shows).
	noNative := false
	before := openwrtCoreFreeTestFixture(t, func(c *config.Config, p *model.Profile) {
		dns(true)(c, p)
		c.NativeResolver = &noNative
	})
	if m := before.materialize(t); m.Core.Action != ExecutionEnsurePresent {
		t.Fatalf("setup: serve_clients on without the native resolver must run the core, got %v", m.Core.Action)
	}
	native := openwrtCoreFreeTestFixture(t, dns(true))
	if m := native.materialize(t); m.Core.Action != ExecutionEnsureAbsent {
		t.Fatalf("serve_clients on with the native resolver: WayHop's own resolver answers the port, the core is not needed; got %v", m.Core.Action)
	}
	after := openwrtCoreFreeTestFixture(t, dns(false))
	if m := after.materialize(t); m.Core.Action != ExecutionEnsureAbsent {
		t.Fatalf("setup: serve_clients off must be core-free, got %v", m.Core.Action)
	}
	// dnsmasq as the not_wired remedy left it.
	port := after.desired.Config.Ports.DNS
	after.server.dnsRunnerOf = func(name string, args ...string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "show dhcp") {
			return "dhcp.@dnsmasq[0]=dnsmasq\ndhcp.@dnsmasq[0].noresolv='1'\n" +
				"dhcp.@dnsmasq[0].server='127.0.0.1#" + strconv.Itoa(port) + "'\n", nil
		}
		return "", nil
	}
	cfg, prof := after.desired.Config, after.desired.Profile
	findings := append(after.server.dnsPlaneFindings(cfg, prof), after.server.dnsPortFindings(cfg, prof)...)
	for _, f := range findings {
		if strings.Contains(f.Item, strconv.Itoa(port)) {
			return
		}
	}
	t.Fatalf("Review says nothing about dnsmasq forwarding every LAN query to 127.0.0.1#%d, which this Apply leaves "+
		"without a listener (core stopped, no native resolver on OpenWrt); findings: %+v", port, findings)
}

// The Telegram bot sent "via WayHop's local proxy" (@proxy, tgbot.go: the only choice for an exit with
// no kernel interface, and the one the bot's own error suggests) dials 127.0.0.1:<mixed>, the core's
// mixed inbound. Before 85ce98c5 this fast plane ran the core without a TUN and the inbound stayed;
// now the plane is core-free, the Apply stops the core (Review: "nothing in this configuration needs
// the sing-box core any more") and the bot, the router's alert channel, goes offline. Same on removing
// the VLESS endpoint the operator chose @proxy for.
func TestOpusD32CoreFreeStopsTheBotsLocalProxy(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, func(cfg *config.Config, p *model.Profile) {
		var keep []model.RoutingList
		for _, rl := range p.RoutingLists {
			if rl.Source == "" {
				keep = append(keep, rl)
			}
		}
		p.RoutingLists = keep
		cfg.Telegram = config.Telegram{Enabled: true, Token: "123:test", Via: viaLocalProxy}
	})
	m := f.materialize(t)
	if m.Core.Action != ExecutionEnsurePresent || !f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
		t.Fatalf("core action = %v, datapathRequiresCore = %v: the bot's path 127.0.0.1:%d has no listener on this plane",
			m.Core.Action, f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile), f.desired.Config.Ports.Mixed)
	}
}

// core-free -> add a remote list. Until its content is loaded the list compiles to no zone, so the
// plan has no CorePin and datapathRequiresCore answered "no core" for a profile whose every passable
// Apply runs one (TestOpenWrtCoreFreeFastRemoteListKeepsCore). The content of a binary rule-set was
// decompiled with the sing-box binary (fetchRemoteSet), which the core.stops finding invited the
// operator to remove on this very plane; then the fetch failed for want of the binary, Review blocked on
// fast_path.remote_not_loaded with no core.unavailable, and the Components page listed sing-box as
// used by nothing (routesThroughCore reads the same answer): nothing pointed to the way out.
// WayHop now reads the usual rule-set versions itself (internal/srs), but an unloaded list's content
// is still unknown: it may hold matchers only the core matches, or a version only the binary reads.
// Only a list the kernel holds by itself (generator.FastPlaneCoreFreeHeld) frees the core.
func TestOpusD32UnloadedRemoteListStillNeedsTheCore(t *testing.T) {
	old := fastRemoteAutoFetch
	fastRemoteAutoFetch = false
	defer func() { fastRemoteAutoFetch = old }()
	f := openwrtCoreFreeTestFixture(t, nil)
	f.server.fastDNS.remote = nil // not fetched yet: a reboot, or the decompile failed
	if !f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
		t.Fatal("datapathRequiresCore = false for a profile with an enabled remote list (CorePin keeps the core once it loads)")
	}
}
