package generator

import (
	"slices"

	"wayhop/internal/model"
)

// ownAddresses are the addresses that mean "this machine" to whoever dials them.
var ownAddresses = []string{"127.0.0.0/8", "0.0.0.0/8", "::1/128", "::/128", "::ffff:127.0.0.0/104", "::ffff:0.0.0.0/104"}

// refuseRouterItself closes the way from a home device to the services the router keeps for itself. With
// FakeIP the device connects to a name, not to an address, and where the router itself looks that name up
// and dials it, a name whose address is 127.0.0.1 (anyone can publish one) led to the router's loopback. On
// KeeneticOS that is its whole control interface, which asks no password there. So before a connection to a
// name goes such a way out (dialledHere), the name is looked up and the router's own addresses are refused.
// The way out would look it up a moment later, with the same resolver.
//
// Without FakeIP a device connects to an address, and none of these can be sent to a router. rules[:start]
// are WayHop's guard rules, which stay first and untouched. It returns the resolver the lookups name.
func refuseRouterItself(cfg map[string]any, start int, plugins []Plugin, blockDefault bool) string {
	dns, _ := cfg["dns"].(map[string]any)
	route, _ := cfg["route"].(map[string]any)
	fake := false
	forEachObject(dns["servers"], func(s map[string]any) { fake = fake || s["type"] == "fakeip" })
	if !fake || route == nil {
		return ""
	}
	here := dialledHere(cfg["outbounds"], plugins)
	d, _ := route["default_domain_resolver"].(map[string]any)
	server := asStr(d["server"])

	rules, _ := route["rules"].([]map[string]any)
	out := slices.Clone(rules[:start])
	guard := func(match map[string]any) {
		look := map[string]any{}
		for k, v := range match {
			look[k] = v
		}
		look["action"] = "resolve"
		if server != "" {
			look["server"] = server
		}
		refuse := map[string]any{"ip_cidr": ownAddresses, "action": "reject"}
		if len(match) > 0 {
			refuse = map[string]any{"type": "logical", "mode": "and", "action": "reject",
				"rules": []map[string]any{match, {"ip_cidr": ownAddresses}}}
		}
		out = append(out, look, refuse)
	}
	for _, r := range rules[start:] {
		if r["action"] == "route" && here[asStr(r["outbound"])] {
			match := map[string]any{}
			for k, v := range r {
				if !slices.Contains(routeOptionKeys, k) {
					match[k] = v
				}
			}
			guard(match)
		}
		out = append(out, r)
	}
	if !blockDefault && here[asStr(route["final"])] {
		guard(nil)
	}
	route["rules"] = out
	return server
}

// dialledHere are the ways out on which this router looks a name up and dials the address: directly,
// through a tunnel of the kernel (a direct outbound held to an interface, and the core holds no loopback
// address to one), through ByeDPI (a program on the router), and through a group of nothing else. A group
// with any other member is left alone: that one's far end looks the name up, and the router must not.
func dialledHere(outbounds any, plugins []Plugin) map[string]bool {
	here, members := map[string]bool{}, map[string][]string{}
	forEachObject(outbounds, func(o map[string]any) {
		tag := asStr(o["tag"])
		if o["type"] == "direct" {
			here[tag] = true
		} else if m := strs(o["outbounds"]); len(m) > 0 {
			members[tag] = m
		}
	})
	for _, p := range plugins {
		if p.Endpoint.Engine == model.EngineByeDPI {
			here[p.Endpoint.ID] = true
		}
	}
	for range members { // a group may hold a group
		for tag, m := range members {
			if !slices.ContainsFunc(m, func(t string) bool { return !here[t] }) {
				here[tag] = true
			}
		}
	}
	return here
}

// settleRouterItself points those lookups at the resolver the config ends up with: an operator's core
// override may have replaced the DNS servers, and a rule naming one that is gone stops the core.
func settleRouterItself(cfg map[string]any, server string) {
	route, _ := cfg["route"].(map[string]any)
	d, _ := route["default_domain_resolver"].(map[string]any)
	now := asStr(d["server"])
	if server == "" || now == server {
		return
	}
	forEachObject(route["rules"], func(r map[string]any) {
		if r["action"] == "resolve" && r["server"] == server {
			if r["server"] = now; now == "" {
				delete(r, "server")
			}
		}
	})
}
