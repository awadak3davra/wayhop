package server

import (
	"net/netip"
	"os"
	"slices"
	"strings"

	"wayhop/internal/generator"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// findingDeviceMoved: a device group knows a device by an address the device no longer has.
const findingDeviceMoved = "device.address_changed"

// movedDevice is a device whose group stores its MAC address and an address it had before.
type movedDevice struct {
	name, old, now string
	lists          []string // ids of the lists that no longer find it
}

// systemLANPairs is every MAC and address the router sees together now, from the DHCP leases and the
// ARP table; a variable so tests supply their own. Unlike lanDevices it keeps all addresses of a MAC.
var systemLANPairs = func() []deviceInfo {
	var out []deviceInfo
	if b, err := os.ReadFile("/tmp/dhcp.leases"); err == nil {
		out = append(out, dhcpDevices(string(b))...)
	}
	if b, err := os.ReadFile("/proc/net/arp"); err == nil {
		out = append(out, parseARP(string(b))...)
	}
	return out
}

// movedDevices finds the devices the core no longer recognises. The kernel's rules match a group member
// by its MAC address or its IP address; the core has the IP address alone (generator.ListDeviceByAddress).
// So once DHCP or a new home network gives the device another one, those lists stop applying to it, and
// apply to whatever gets the old address. A device counts as moved only when the router sees its MAC
// address, at none of the stored addresses: one that is off, or still at the old one too, does not.
func movedDevices(prof *model.Profile, mode string, seen []deviceInfo) []movedDevice {
	var out []movedDevice
	at := map[string]int{}
	for i := range prof.RoutingLists {
		rl := &prof.RoutingLists[i]
		if !generator.ListDeviceByAddress(prof, rl, mode) {
			continue
		}
		var known []netip.Prefix
		for _, g := range prof.DeviceGroups {
			if slices.Contains(rl.ScopeGroups, g.ID) {
				for _, m := range g.Members {
					if p, ok := memberPrefix(m.IP); ok {
						known = append(known, p)
					}
				}
			}
		}
		for _, g := range prof.DeviceGroups {
			if !slices.Contains(rl.ScopeGroups, g.ID) {
				continue
			}
			for _, m := range g.Members {
				mac := strings.ToLower(strings.TrimSpace(m.MAC))
				old, ok := memberPrefix(m.IP)
				if mac == "" || !ok || !old.IsSingleIP() || !old.Addr().Is4() {
					continue
				}
				name, now := g.Name, ""
				for _, d := range seen {
					a, err := netip.ParseAddr(d.IP)
					if err != nil || !a.Is4() || !strings.EqualFold(d.MAC, mac) {
						continue
					}
					if slices.ContainsFunc(known, func(p netip.Prefix) bool { return p.Contains(a) }) {
						now = ""
						break
					}
					if now == "" {
						now = a.String()
					}
					if d.Hostname != "" {
						name = d.Hostname
					}
				}
				if now == "" {
					continue
				}
				key := mac + " " + old.String()
				j, have := at[key]
				if !have {
					j = len(out)
					at[key] = j
					out = append(out, movedDevice{name: name, old: old.Addr().String(), now: now})
				}
				if !slices.Contains(out[j].lists, rl.ID) {
					out[j].lists = append(out[j].lists, rl.ID)
				}
			}
		}
	}
	return out
}

// memberPrefix reads a group member's address, a single one or a network.
func memberPrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	return p, err == nil
}

// movedDeviceFindings is what Review says of them, once per device.
func movedDeviceFindings(moved []movedDevice) []PlanFinding {
	var out []PlanFinding
	for _, d := range moved {
		out = append(out, PlanFinding{
			ID: findingDeviceMoved, Setting: "device group", Item: d.name + ": " + d.old + " → " + d.now,
			Severity: platform.SeverityDegraded, Reason: platform.ReasonSavedValueIncompat, Blocks: platform.BlocksNothing,
		})
	}
	return out
}

// movedDeviceNotes is the same by list, for the Routing page: a device moves without any change here,
// so Review may not be opened for weeks.
func movedDeviceNotes(moved []movedDevice) map[string]string {
	out := map[string]string{}
	for _, d := range moved {
		for _, id := range d.lists {
			if out[id] == "" {
				out[id] = d.name + " now has the address " + d.now + ", and this list knows it at " + d.old
			}
		}
	}
	return out
}
