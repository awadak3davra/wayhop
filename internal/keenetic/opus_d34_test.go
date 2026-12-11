package keenetic

import (
	"testing"

	"wayhop/internal/model"
)

// OPUS-D34: dnsPlaneCoreReasons beyond the default server.

// The DNS reason for a userspace or foreign detour is empty (the forwarder binds their devices), while a
// group of them keeps the core through the plan-level group reason, not through the DNS plane.
func TestOpusD34DNSReasonsForDeviceOnlyDetours(t *testing.T) {
	p := &model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "us", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Enabled: true, AWGUserspace: true},
			{ID: "external-awg1", Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG, Owner: model.OwnerExternal,
				Enabled: true, Params: map[string]any{"interface": "awg1"}},
		},
		DNS: &model.DNSSettings{Enabled: true, ServeClients: true, Servers: []model.DNSServer{
			{Tag: "a", Type: "https", Server: "1.1.1.1", Detour: "us", Enabled: true},
			{Tag: "b", Type: "tls", Server: "9.9.9.9", Detour: "external-awg1", Enabled: true},
		}},
	}
	planes := RoutePlanes{NativeResolver: true, Userspace: map[string]string{"us": "whawg0"},
		Foreign: map[string]string{"external-awg1": "awg1"}}
	if r := dnsPlaneCoreReasons(p, planes); len(r) != 0 {
		t.Fatalf("device-only detours keep the core: %v", r)
	}
	// Without the native resolver both encrypted servers need the core.
	if r := dnsPlaneCoreReasons(p, RoutePlanes{}); len(r) == 0 {
		t.Fatal("encrypted resolvers ran without core or forwarder")
	}
}

// A disabled endpoint as the default server's detour is never carried natively.
func TestOpusD34DisabledEndpointDetourKeepsCore(t *testing.T) {
	p := &model.Profile{
		Endpoints: []model.Endpoint{{ID: "a", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG}},
		DNS: &model.DNSSettings{Enabled: true, ServeClients: true, Servers: []model.DNSServer{
			{Tag: "a", Type: "https", Server: "1.1.1.1", Detour: "a", Enabled: true}}},
	}
	if ok, _ := NativeResolverCarriesDefault(p, RoutePlanes{NativeResolver: true}); ok {
		t.Fatal("detour to a disabled endpoint carried natively")
	}
}

// An enabled server nothing queries (not the default, no per-name rule) still keeps the core when it is
// named by hostname: on a core-free plane only the default server is ever asked.
