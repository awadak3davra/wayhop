package generator

import (
	"testing"

	"wayhop/internal/model"
)

func TestFastPlaneCoreFree(t *testing.T) {
	base := func() *model.Profile {
		return &model.Profile{
			Endpoints: []model.Endpoint{{ID: "awg", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Enabled: true}},
			RoutingLists: []model.RoutingList{
				{ID: "names", Enabled: true, Outbound: "awg", Manual: []string{"example.com"}},
				{ID: "remote", Enabled: true, Outbound: "awg", Source: "https://example.org/list.srs"},
			},
		}
	}
	// A remote list keeps the core unless the kernel holds it (loaded natively, expressible, on flash).
	if FastPlaneCoreFree(base()) {
		t.Fatal("a remote list was called core-free")
	}
	if FastPlaneCoreFreeHeld(base(), false, func(string) bool { return false }) {
		t.Fatal("a remote list the kernel does not hold was called core-free")
	}
	if !FastPlaneCoreFreeHeld(base(), false, func(id string) bool { return id == "remote" }) {
		t.Fatal("a remote list the kernel holds by itself still needs the core")
	}
	twoRemote := base()
	twoRemote.RoutingLists = append(twoRemote.RoutingLists, model.RoutingList{ID: "other", Enabled: true, Outbound: "awg", Source: "https://example.org/b.srs"})
	if FastPlaneCoreFreeHeld(twoRemote, false, func(id string) bool { return id == "remote" }) {
		t.Fatal("one held remote list freed the core of another that is not held")
	}
	manualOnly := base()
	manualOnly.RoutingLists = manualOnly.RoutingLists[:1]
	if !FastPlaneCoreFree(manualOnly) {
		t.Fatal("kernel endpoints with name lists need no core on a fast plane")
	}
	p := base()
	p.Endpoints = append(p.Endpoints, model.Endpoint{ID: "vless", Engine: model.EngineSingBox, Protocol: "vless", Enabled: true})
	if FastPlaneCoreFree(p) {
		t.Fatal("a proxy endpoint needs the core")
	}
	p = base()
	p.DNS = &model.DNSSettings{Enabled: true, ServeClients: true}
	if FastPlaneCoreFree(p) {
		t.Fatal("the core's DNS listener for clients needs the core")
	}
	p = base()
	p.Rules = []model.Rule{{Default: true, Outbound: "awg"}}
	if FastPlaneCoreFree(p) {
		t.Fatal("a default out a tunnel needs the core")
	}
	p = base()
	p.Endpoints[0].Engine = model.EngineExternal
	p.RoutingLists[0].Manual = append(p.RoutingLists[0].Manual, "2001:db8::/32")
	if FastPlaneCoreFree(p) {
		t.Fatal("an IPv6 carve-out beside an External egress needs the core")
	}
}
