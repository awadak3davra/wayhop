package keenetic

import (
	"testing"

	"wayhop/internal/model"
)

// OPUS-D33 F1: the DNS plane's strategy (ipv4_only / ipv6_only / prefer_*) is applied only by the
// core (generator singbox.go emits dns.strategy); internal/dnsfwd forwards every qtype untouched.
// With NativeResolver on, a serve_clients plane whose default is DoH by address is judged core-free,
// so the router stops filtering AAAA the operator asked to drop.
func TestOpusD33StrategyNeedsCoreWithNativeResolver(t *testing.T) {
	p := &model.Profile{DNS: &model.DNSSettings{
		Enabled:      true,
		ServeClients: true,
		Strategy:     "ipv4_only",
		Final:        "cf",
		Servers: []model.DNSServer{{
			Tag: "cf", Type: "https", Server: "1.1.1.1", Enabled: true,
		}},
	}}
	planes := RoutePlanes{NativeResolver: true}
	if ok, _ := NativeResolverCarriesDefault(p, planes); ok && len(dnsPlaneCoreReasons(p, planes)) == 0 {
		t.Fatalf("strategy %q is judged carried by WayHop's forwarder, which forwards AAAA untouched", p.DNS.Strategy)
	}
}
