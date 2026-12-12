package server

import (
	"strings"
	"testing"

	"wayhop/internal/pbr"
)

// An older build pinned every private destination to main (`ip rule add to <cidr> lookup main
// priority 147..149`, no fwmark). After the upgrade the stored artifact is re-rendered: the superseded
// lines must be retired, and since a retire runs after the install and an unnamed fwmark is a
// wildcard to the kernel, none of them may share a priority with the scoped pins that replace them.
func TestPrivatePinLegacyRetiredOnRerender(t *testing.T) {
	plan := &pbr.Plan{Table: "wayhop_pbr", Mask: 0x00ff0000,
		Egresses: []pbr.Egress{{Tag: "direct", Kind: pbr.EgressWAN, Mark: 0x10000, Table: 254},
			{Tag: "wg1", Kind: pbr.EgressInterface, Iface: "wr_wg1", Mark: 0x20000, Table: 151}},
		Zones: []pbr.Zone{{Name: "list_media", EgressTag: "wg1", Mark: 0x20000, V4: []string{"203.0.113.0/24"}}},
	}
	newIP := plan.RenderIP(exactKernelOptions())
	var oldIP []string
	for _, c := range newIP {
		if !strings.Contains(c, " lookup main priority ") {
			oldIP = append(oldIP, c)
		}
	}
	legacy := []string{
		"ip rule add to 10.0.0.0/8 lookup main priority 147",
		"ip rule add to 172.16.0.0/12 lookup main priority 148",
		"ip rule add to 192.168.0.0/16 lookup main priority 149",
	}
	oldIP = append(append([]string(nil), legacy...), oldIP...)
	retire := supersededKernelCommands(oldIP, newIP)
	for _, l := range legacy {
		if want := strings.Replace(l, " add ", " del ", 1); !strings.Contains(strings.Join(retire, "\n"), want) {
			t.Errorf("retire lacks %q: %v", want, retire)
		}
	}
	for _, c := range newIP {
		if !strings.Contains(c, " lookup main priority ") {
			continue
		}
		for _, p := range []string{" priority 147", " priority 148", " priority 149"} {
			if strings.HasSuffix(c, p) {
				t.Errorf("scoped pin %q shares a legacy priority: the retire would delete it", c)
			}
		}
	}
	// The scoped pins are not themselves retired.
	for _, c := range retire {
		if strings.Contains(c, " fwmark ") && strings.Contains(c, " lookup main ") {
			t.Errorf("retire removes a scoped pin: %q", c)
		}
	}
}
