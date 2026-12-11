package server

import (
	"testing"

	"wayhop/internal/pbr"
)

// A domain list scoped to a device known only by its IPv4 address: the renderer owns the zone's
// inet6 dest set (a domain zone is dual-stack) but, rightly, writes no ip6tables rule for it (the
// device has no IPv6 identity). The postcheck then calls the plane drifted. Even fed the whole
// rendered script as both rule dumps, the set is unread.
func TestOpusD10PostcheckSourceScopedDomainZoneV6SetUnread(t *testing.T) {
	io := pbr.IpsetOptions{WanIface: "eth0"}
	plan := &pbr.Plan{
		Mask: 0x00ff0000,
		Egresses: []pbr.Egress{
			{Tag: "wan", Kind: pbr.EgressWAN, Table: 254},
			{Tag: "nl", Kind: pbr.EgressInterface, Iface: "nwg1", Mark: 0x00010000, Table: 151},
		},
		Zones: []pbr.Zone{
			{Name: "dom", EgressTag: "nl", Mark: 0x00010000, Domains: []string{"youtube.com"},
				SrcScoped: true, SrcV4: []string{"192.168.1.50/32"}},
		},
	}
	script := plan.RenderIptablesScript(io)
	if got := unreferencedSets(setsTheProgramReads(plan.IpsetNames(io), script), script, script, true); len(got) != 0 {
		t.Fatalf("sets the rendered plane never reads, judged drift by the postcheck: %v", got)
	}
}
