package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"wayhop/internal/generator"
	"wayhop/internal/pbr"
)

// coretuns.go is the sing-box half of pbr/coretun.go: on KeeneticOS every exit only the core carries
// has a TUN the kernel plane routes that exit's lists into.

const (
	coreTunTagPrefix = "tun-exit-"
	// coreTunMTU is the LAN's: a forwarded packet is never larger, and nothing is encapsulated in the TUN.
	coreTunMTU = 1500
)

// injectCoreTuns adds the TUNs to a core config, and route rules ahead of every other rule: what enters
// a TUN leaves by its exit and by nothing else, port 53 included. So no guard, DNS hijack, list or
// default below can send it out directly. blockQUIC keeps the setting's reject for them.
func injectCoreTuns(config []byte, tuns []pbr.CoreTun, blockQUIC bool, coreVersion string) ([]byte, error) {
	if len(tuns) == 0 {
		return config, nil
	}
	var cfg map[string]any
	if err := json.Unmarshal(config, &cfg); err != nil {
		return nil, fmt.Errorf("the core runs no config: %w", err)
	}
	inbounds, _ := cfg["inbounds"].([]any)
	has := func(list any, tag string) bool {
		items, _ := list.([]any)
		for _, v := range items {
			if m, ok := v.(map[string]any); ok && m["tag"] == tag {
				return true
			}
		}
		return false
	}
	var tags []string
	var rules []any
	for _, t := range tuns {
		if !has(cfg["outbounds"], t.Outbound) && !has(cfg["endpoints"], t.Outbound) {
			return nil, fmt.Errorf("the core's config has no outbound %q", t.Outbound)
		}
		tag := coreTunTagPrefix + strings.TrimPrefix(t.Iface, "wrpx_")
		if has(inbounds, tag) {
			return nil, fmt.Errorf("the core's config already has an inbound %q", tag)
		}
		tags = append(tags, tag)
		// IPv4 only: an IPv6 address on a TUN has NDM fill its log (dropTUNIPv6WithoutAutoRoute). The
		// plane's table refuses the lists' IPv6 instead.
		inbounds = append(inbounds, map[string]any{
			"type": "tun", "tag": tag, "interface_name": t.Iface, "address": []string{t.Addr}, "mtu": coreTunMTU,
			"auto_route": false, "strict_route": false, "stack": "gvisor",
		})
		rules = append(rules, map[string]any{"inbound": []string{tag}, "action": "route", "outbound": t.Outbound})
	}
	if blockQUIC {
		reject := generator.QUICRejectRule()
		reject["inbound"] = tags
		rules = append([]any{reject}, rules...)
	}
	cfg["inbounds"] = inbounds
	route, _ := cfg["route"].(map[string]any)
	if route == nil {
		route = map[string]any{}
		cfg["route"] = route
	}
	existing, _ := route["rules"].([]any)
	route["rules"] = append(rules, existing...)
	generator.FitTUNToCore(cfg, coreVersion)
	return json.MarshalIndent(cfg, "", "  ")
}

// coreTunKeeper puts the routes into the core's TUNs back whenever a device (re)appears: a TUN lives and
// dies with the core, and the kernel drops the table's route with it. Until then a kill-switched
// table drops, any other falls through to the provider, as for a tunnel that is down. The TUN carries no
// IPv6, so its table refuses it at once: a list's IPv6 neither leaves by the provider nor waits for a
// timeout.
type coreTunKeeper struct {
	plan *pbr.Plan         // an Apply or a re-install may have written the tables anew
	seen map[string]string // "device/table" -> the ifindex its routes were written for
}

// coreTunIndex is a device's ifindex, "" while there is none. A variable for tests.
var coreTunIndex = func(dev string) string {
	b, err := os.ReadFile("/sys/class/net/" + dev + "/ifindex")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (k *coreTunKeeper) tick(ctx context.Context, plan *pbr.Plan, artifact executionKernelIpsetArtifactV1) {
	if plan == nil {
		return
	}
	if k.plan != plan {
		k.plan, k.seen = plan, nil
	}
	now := map[string]string{}
	var b strings.Builder
	for _, e := range plan.Egresses {
		if !e.Core || e.Table == 0 {
			continue
		}
		idx := coreTunIndex(e.Iface)
		if idx == "" {
			continue
		}
		key := fmt.Sprintf("%s/%d", e.Iface, e.Table)
		now[key] = idx
		if k.seen[key] == idx {
			continue
		}
		b.WriteString(pbr.CheckRepliesByMark(e.Iface))
		fmt.Fprintf(&b, "ip route replace default dev %s table %d 2>/dev/null || true\n", e.Iface, e.Table)
		fmt.Fprintf(&b, "ip -6 route replace unreachable default table %d 2>/dev/null || true\n", e.Table)
	}
	if b.Len() == 0 {
		k.seen = now
		return
	}
	if err := keeneticRunPlaneProgram(ctx, artifact, b.String()); err == nil {
		k.seen = now
	}
}
