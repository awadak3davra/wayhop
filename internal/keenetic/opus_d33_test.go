package keenetic

import (
	"strings"
	"testing"

	"wayhop/internal/model"
)

func opusD33Profile(strategy, subnet string) *model.Profile {
	return &model.Profile{DNS: &model.DNSSettings{
		Enabled:      true,
		ServeClients: true,
		Strategy:     strategy,
		ClientSubnet: subnet,
		Final:        "cf",
		Servers: []model.DNSServer{{
			Tag: "cf", Type: "https", Server: "1.1.1.1", Enabled: true,
		}},
	}}
}

// OPUS-D33 F1, revisited: WayHop's own resolver applies the DNS plane's strategy itself
// (dnsfwd/strategy.go: ipv4_only leaves AAAA out of every reply, ipv6_only A), so a strategy is no
// reason to keep the core for a plane the forwarder carries. A client subnet still is: the forwarder
// sends no EDNS0 client-subnet option.
func TestOpusD33StrategyIsCarriedByTheNativeResolver(t *testing.T) {
	planes := RoutePlanes{NativeResolver: true}
	for _, strategy := range []string{"ipv4_only", "ipv6_only", "prefer_ipv4", "prefer_ipv6"} {
		p := opusD33Profile(strategy, "")
		if ok, why := NativeResolverCarriesDefault(p, planes); !ok {
			t.Fatalf("%s: the forwarder does not carry the default: %s", strategy, why)
		}
		if reasons := dnsPlaneCoreReasons(p, planes); len(reasons) != 0 {
			t.Fatalf("strategy %q still asks for the core: %v", strategy, reasons)
		}
	}
}

func TestOpusD33ClientSubnetStillNeedsTheCore(t *testing.T) {
	planes := RoutePlanes{NativeResolver: true}
	for _, strategy := range []string{"", "ipv4_only"} {
		reasons := dnsPlaneCoreReasons(opusD33Profile(strategy, "203.0.113.0/24"), planes)
		if len(reasons) != 1 || !strings.Contains(reasons[0], "client subnet") || strings.Contains(reasons[0], "strategy") {
			t.Fatalf("strategy %q with a client subnet: reasons = %v", strategy, reasons)
		}
	}
	// The exported walk OpenWrt asks agrees.
	if got := DNSPlaneCoreReasons(opusD33Profile("ipv4_only", ""), planes); len(got) != 0 {
		t.Fatalf("DNSPlaneCoreReasons with a strategy = %v", got)
	}
	if got := DNSPlaneCoreReasons(opusD33Profile("", "203.0.113.0/24"), planes); len(got) != 1 {
		t.Fatalf("DNSPlaneCoreReasons with a client subnet = %v", got)
	}
}

// Without WayHop's own resolver the core answers clients, strategy or not.
func TestOpusD33WithoutTheNativeResolverTheCoreAnswers(t *testing.T) {
	if got := dnsPlaneCoreReasons(opusD33Profile("ipv4_only", ""), RoutePlanes{}); len(got) == 0 {
		t.Fatal("a plane serving clients without the native resolver must ask for the core")
	}
}
