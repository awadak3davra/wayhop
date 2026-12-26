package netvpn

import (
	"fmt"
	"strings"
)

// openwrt_firewall.go attaches an AmneziaWG interface to a firewall zone, which is what makes the
// tunnel usable rather than merely present: without a zone, fw4 has no policy for traffic entering
// or leaving it and the interface sits there doing nothing.
//
// Zones are usually ANONYMOUS uci sections (the device addresses them as @zone[0], @zone[1],
// @zone[2]), so the only stable handle is the `name` option. Writing to a remembered index is the bug this file
// exists to avoid: adding or deleting any zone shifts every index after it, and a plan built
// yesterday would attach the tunnel to whichever zone happens to occupy that slot today. The live
// router illustrates the risk exactly: its zones are lan, wan and vpn at indices 0, 1, 2, and the
// tunnels are attached to the third.
//
// The index is therefore resolved at PLAN time and carried with the name it resolved to, so the
// check immediately before writing can confirm the slot still holds the zone the plan meant.

// Zone is one firewall zone as the device reports it.
type Zone struct {
	Ref      string   // uci section reference, e.g. "@zone[2]", or "wan" for a named zone
	Name     string   // the stable handle, e.g. "vpn"
	Networks []string // interfaces attached to it
	Devices  []string // raw devices attached to it, netifd or not (see openwrt_bind.go)
}

// ParseFirewallZones reads `uci show firewall` into the zones it declares, in device order.
//
// A zone is either anonymous, printed as firewall.@zone[N], or NAMED, printed as firewall.<name>
// (`uci rename firewall.@zone[1]=wan`, or `uci set firewall.vpn=zone` as the OpenWrt WireGuard guide
// does). Ref is whichever of the two the device printed, so a command built from it addresses the
// same section. A named section is a zone only by its declaration line, firewall.<name>=zone, which
// uci show prints before the section's options; a named rule or forwarding is skipped like an
// anonymous one.
func ParseFirewallZones(out string) []Zone {
	idx := map[string]*Zone{}
	var order []string
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "firewall.") {
			continue
		}
		eq := strings.Index(ln, "=")
		if eq < 0 {
			continue
		}
		lhs, rhs := ln[len("firewall."):eq], ln[eq+1:]
		var ref, opt string
		if strings.HasPrefix(lhs, "@") {
			// An anonymous reference is "@zone[N]" and an option adds ".name" / ".network" after it.
			// The bracket, not a dot, is what ends the section reference.
			close := strings.Index(lhs, "]")
			if !strings.HasPrefix(lhs, "@zone[") || close < 0 {
				continue
			}
			ref, opt = lhs[:close+1], strings.TrimPrefix(lhs[close+1:], ".")
		} else {
			ref, opt, _ = strings.Cut(lhs, ".")
			if !validSectionName(ref) {
				continue
			}
			if opt == "" && strings.Trim(rhs, "'") == "zone" && idx[ref] == nil {
				idx[ref] = &Zone{Ref: ref}
				order = append(order, ref)
			}
			if idx[ref] == nil {
				continue // a named section of another type
			}
		}
		z := idx[ref]
		if z == nil {
			z = &Zone{Ref: ref}
			idx[ref] = z
			order = append(order, ref)
		}
		switch opt {
		case "":
			// the section declaration itself
		case "name":
			z.Name = first(splitUCIValues(rhs))
		case "network":
			z.Networks = zoneMembers(rhs)
		case "device":
			z.Devices = zoneMembers(rhs)
		}
	}
	out2 := make([]Zone, 0, len(order))
	for _, r := range order {
		out2 = append(out2, *idx[r])
	}
	return out2
}

// validSectionName reports whether s is a named uci section, which uci limits to letters, digits and
// underscore. The check keeps anything else out of the commands a Ref is interpolated into.
func validSectionName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// FindZone returns the zone with the given name. Found is false when it is absent, which the caller
// must treat as "cannot attach" rather than "attach to something else" — a tunnel silently landing
// in the wan zone would be forwarded by wan's policy, and on this router that policy is REJECT.
func FindZone(zones []Zone, name string) (Zone, bool) {
	for _, z := range zones {
		if z.Name == name {
			return z, true
		}
	}
	return Zone{}, false
}

// zoneMembers splits a zone's network or device value as the firewall reads it. A configuration
// carried over from an older OpenWrt has `option network 'wan wan6'`: one value, split on spaces. The
// elements of a list are names as they are.
func zoneMembers(rhs string) []string {
	v := splitUCIValues(rhs)
	if len(v) == 1 {
		return strings.Fields(v[0])
	}
	return v
}

// asListEdits rewrites the zone edits among commands that uci would get wrong because the members are
// one `option` and not a list (zoneMembers), against a fresh `uci show firewall`. `uci add_list` makes
// a list of the option's whole text and the new name: 'wan wan6' 'awg0'. No network is called
// "wan wan6", so the reload took the WAN out of its zone. `uci del_list` leaves an option as it is, so
// the member stayed. Such an option is written out as a list of the same names first. `uci show` does
// not tell a one-name option from a one-name list; del_list is rewritten for both.
func asListEdits(uciFirewall string, commands []string) []string {
	out := make([]string, 0, len(commands))
	written := map[string]bool{}
	for _, c := range commands {
		edit, del := strings.CutPrefix(c, "uci del_list firewall.")
		add := false
		if !del {
			edit, add = strings.CutPrefix(c, "uci add_list firewall.")
		}
		key, val, _ := strings.Cut(edit, "=")
		var held []string
		if (add || del) && !written[key] {
			for _, ln := range strings.Split(uciFirewall, "\n") {
				if rhs, ok := strings.CutPrefix(strings.TrimSpace(ln), "firewall."+key+"="); ok {
					held = splitUCIValues(rhs)
				}
			}
		}
		if len(held) != 1 || (add && !strings.ContainsAny(held[0], " \t")) {
			out = append(out, c)
			continue
		}
		written[key] = true
		out = append(out, "uci -q delete firewall."+key)
		for _, m := range strings.Fields(held[0]) {
			if !del || m != first(splitUCIValues(val)) {
				out = append(out, "uci add_list firewall."+key+"="+q(m))
			}
		}
		if add {
			out = append(out, c)
		}
	}
	return out
}

// ZoneAttachCmds adds iface to the zone's network list, or returns nothing when it is already there.
// Returning nothing matters: uci add_list appends unconditionally, so a re-apply would list the same
// interface twice and fw4 would render duplicate rules for it.
func ZoneAttachCmds(z Zone, iface string) []string {
	for _, n := range z.Networks {
		if n == iface {
			return nil
		}
	}
	return []string{fmt.Sprintf("uci add_list firewall.%s.network=%s", z.Ref, q(iface))}
}

// ZoneDetachCmds removes iface from the zone, or returns nothing when it is not attached.
func ZoneDetachCmds(z Zone, iface string) []string {
	for _, n := range z.Networks {
		if n == iface {
			return []string{fmt.Sprintf("uci del_list firewall.%s.network=%s", z.Ref, q(iface))}
		}
	}
	return nil
}

// FirewallCommitCmds is the mutating tail for the firewall, kept apart from the plan for the same
// reason as CommitCmds. `reload` — a restart of fw4 drops every established connection through the
// router, including the session issuing the command.
func FirewallCommitCmds() []string {
	return []string{"uci commit firewall", "/etc/init.d/firewall reload"}
}
