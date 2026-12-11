package server

import (
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// The path the live trial broke on: a plan compiled the way KeeneticOS compiles it (names collected,
// no nft fast DNS), rendered with the fast-mode options Apply sets, must carry FakeIP in every part of
// the artifact, and the stored artifact must pass its own integrity re-render.
func TestKeeneticFakeIPArtifactEndToEnd(t *testing.T) {
	prof := &model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "awg-a", Engine: model.EngineAmneziaWG, Server: "198.51.100.21", Port: 51820, Enabled: true,
				Params: map[string]any{"interface": "nwg1"}},
			{ID: "awg-b", Engine: model.EngineAmneziaWG, Server: "198.51.100.22", Port: 51820, Enabled: true,
				Params: map[string]any{"interface": "nwg4"}},
		},
		Groups: []model.Group{{ID: "grp", Members: []string{"awg-a", "awg-b"}}},
		RoutingLists: []model.RoutingList{
			{ID: "rl-list", Enabled: true, Outbound: "grp", Manual: []string{"api.example.net"}, FakeIP: true},
			{ID: "plain", Enabled: true, Outbound: "grp", Manual: []string{"example.org"}},
		},
	}
	opt := pbr.Options{CollectDomainZones: true, ListEgresses: true}
	plan, _, err := pbr.Compile(prof, opt)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.HasFakeIPZone() {
		t.Fatal("the KeeneticOS compile options gave no FakeIP zone")
	}
	io := keeneticPBROptions("eth3")
	io.DynamicDomainSets = true
	io.LANIfaces = []string{"br0"}
	io.FakeIPDNS, io.FakeIPState = FakeIPDNS, fakeIPState
	art, err := buildKeeneticKernelIpsetArtifact(plan, exactKernelOptions(), io, keeneticPBRTestTools())
	if err != nil {
		t.Fatal(err)
	}
	conf := string(art.DnsmasqConf)
	if !strings.Contains(conf, "server=/api.example.net/"+FakeIPDNS+"\n") || strings.Contains(conf, "ipset=/api.example.net/") {
		t.Fatalf("dnsmasq conf:\n%s", conf)
	}
	if !strings.Contains(conf, "ipset=/example.org/") {
		t.Fatalf("the plain list lost its set:\n%s", conf)
	}
	script := string(art.Script)
	for _, want := range []string{"-j " + pbr.FakeIPChain, "-d " + pbr.FakeIPPrefix + " -j REJECT", pbr.FakeIPNatFile(fakeIPState)} {
		if !strings.Contains(script, want) {
			t.Fatalf("program lacks %q", want)
		}
	}
	if art.FakeIPDNS != FakeIPDNS || art.FakeIPState != fakeIPState {
		t.Fatalf("stored FakeIP fields %q %q", art.FakeIPDNS, art.FakeIPState)
	}
	if !strings.Contains(string(art.Teardown), "-X "+pbr.FakeIPChain) {
		t.Fatal("teardown leaves the FakeIP chain")
	}
	stored := executionKernelArtifactV1{Action: ExecutionEnsurePresent, Plan: plan, Ipset: art}
	if !validExactKernelPresentIpsetArtifact(stored) {
		t.Fatal("the stored artifact fails its own integrity re-render")
	}
}
