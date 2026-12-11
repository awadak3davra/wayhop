package server

import (
	"reflect"
	"strings"
	"testing"

	"wayhop/internal/dnsfwd"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

func nativeResolverTestProfile(servers ...model.DNSServer) *model.Profile {
	return &model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "awg-a", Engine: model.EngineAmneziaWG, Enabled: true},
			{ID: "awg-b", Engine: model.EngineAmneziaWG, Enabled: true},
			{ID: "awg-c", Engine: model.EngineAmneziaWG, Enabled: true},
		},
		Groups: []model.Group{{ID: "grp", Members: []string{"awg-a", "awg-b", "awg-c"}}},
		DNS:    &model.DNSSettings{Enabled: true, Servers: servers},
	}
}

var nativeResolverTestBindings = map[string]string{"awg-a": "nwg1", "awg-b": "nwg4"}

// Clients' queries went to the default server only; the others answered per-name rules or bootstrap
// lookups. Falling over to another resolver would send queries meant for a tunnel by the WAN.
func TestNativeResolverUpstreamsUseTheDefaultServerOnly(t *testing.T) {
	p := nativeResolverTestProfile(
		model.DNSServer{Tag: "dns_local", Type: "local", Enabled: true},
		model.DNSServer{Tag: "bootstrap", Type: "udp", Server: "1.1.1.1", Detour: "direct", Enabled: true},
		model.DNSServer{Tag: "main", Type: "https", Server: "1.1.1.1", Detour: "awg-a", Enabled: true},
	)
	p.DNS.Final = "main"
	got, skipped := nativeResolverUpstreams(p, nativeResolverTestBindings)
	want := []dnsfwd.Upstream{{Tag: "main", Type: "https", Addr: "1.1.1.1", SNI: "1.1.1.1", Iface: "nwg1"}}
	if !reflect.DeepEqual(got, want) || len(skipped) != 0 {
		t.Fatalf("got %+v skipped %q", got, skipped)
	}
	// Without a final the first enabled server is the default, as in the core.
	p.DNS.Final = ""
	p.DNS.Servers[0].Enabled = false
	got, _ = nativeResolverUpstreams(p, nativeResolverTestBindings)
	if len(got) != 1 || got[0].Tag != "bootstrap" || got[0].Iface != "" {
		t.Fatalf("want the first enabled server, got %+v", got)
	}
}

func TestNativeResolverUpstreamsExpandGroupMembers(t *testing.T) {
	p := nativeResolverTestProfile(model.DNSServer{Tag: "dot", Type: "tls", Server: "9.9.9.9", ServerPort: 853, SNI: "dns.quad9.net", Detour: "grp", Enabled: true})
	got, skipped := nativeResolverUpstreams(p, nativeResolverTestBindings)
	want := []dnsfwd.Upstream{
		{Tag: "dot@nwg1", Type: "tls", Addr: "9.9.9.9:853", SNI: "dns.quad9.net", Iface: "nwg1"},
		{Tag: "dot@nwg4", Type: "tls", Addr: "9.9.9.9:853", SNI: "dns.quad9.net", Iface: "nwg4"},
	}
	if !reflect.DeepEqual(got, want) || len(skipped) != 0 {
		t.Fatalf("got %+v skipped %q", got, skipped)
	}
}

// What the forwarder cannot carry yields no upstream at all, never a WAN path.
func TestNativeResolverUpstreamsRefuseWhatTheyCannotCarry(t *testing.T) {
	cases := map[string]model.DNSServer{
		"no device":  {Tag: "x", Type: "https", Server: "1.1.1.1", Detour: "awg-c", Enabled: true},
		"hostname":   {Tag: "x", Type: "https", Server: "dns.example.net", Enabled: true},
		"doq":        {Tag: "x", Type: "quic", Server: "1.1.1.1", Enabled: true},
		"local":      {Tag: "x", Type: "local", Enabled: true},
		"no such id": {Tag: "x", Type: "udp", Server: "1.1.1.1", Detour: "missing", Enabled: true},
	}
	for name, srv := range cases {
		got, skipped := nativeResolverUpstreams(nativeResolverTestProfile(srv), nativeResolverTestBindings)
		if len(got) != 0 || len(skipped) != 1 || !strings.HasPrefix(skipped[0], "x:") {
			t.Fatalf("%s: got %+v skipped %q", name, got, skipped)
		}
	}
}

func TestNativeResolverUpstreamsOffPlane(t *testing.T) {
	if got, skipped := nativeResolverUpstreams(&model.Profile{}, nil); got != nil || skipped != nil {
		t.Fatal("no DNS plane means no forwarder")
	}
	p := nativeResolverTestProfile(model.DNSServer{Tag: "a", Type: "udp", Server: "1.1.1.1", Enabled: true})
	p.DNS.Enabled = false
	if got, _ := nativeResolverUpstreams(p, nil); got != nil {
		t.Fatal("a disabled DNS plane means no forwarder")
	}
}

func TestCoreStopsFinding(t *testing.T) {
	if _, ok := coreStopsFinding(true, true); ok {
		t.Fatal("a plan that keeps the core stops nothing")
	}
	if _, ok := coreStopsFinding(false, false); ok {
		t.Fatal("nothing to stop when no core runs")
	}
	f, ok := coreStopsFinding(false, true)
	if !ok || f.ID != "core.stops" || f.Blocks != platform.BlocksNothing {
		t.Fatalf("want the core.stops note, got %+v", f)
	}
}
