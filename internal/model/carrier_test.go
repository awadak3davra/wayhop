package model

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func carrierTun(id, iface, server string) Endpoint {
	return Endpoint{ID: id, Name: id, Engine: EngineExternal, Protocol: ProtoAmneziaWG, Owner: OwnerExternal,
		Params:  map[string]any{"interface": iface, "ndm_name": "Wireguard" + strings.TrimPrefix(iface, "nwg"), "endpoint_ip": server},
		Enabled: true}
}

func carrierProfile() Profile {
	ca := carrierTun("ca", "nwg20", "203.0.113.10")
	ca.Carrier = &Carrier{Paths: []string{"ru1", "nl"}, Direct: true, Probe: "10.0.0.1"}
	return Profile{Endpoints: []Endpoint{ca, carrierTun("ru1", "nwg0", "198.51.100.5"), carrierTun("nl", "nwg1", "198.51.100.9")}}
}

func TestCarrierValid(t *testing.T) {
	p := carrierProfile()
	if err := p.Validate(); err != nil {
		t.Fatalf("valid carrier refused: %v", err)
	}
}

// An endpoint without a carrier marshals exactly as before the field existed.
func TestCarrierNilIsByteIdentical(t *testing.T) {
	e := carrierTun("x", "nwg3", "198.51.100.4")
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "carrier") {
		t.Fatalf("nil carrier serialized: %s", b)
	}
	var back Endpoint
	if err := json.Unmarshal(b, &back); err != nil || back.Carrier != nil {
		t.Fatalf("round trip: %v %+v", err, back.Carrier)
	}
}

func TestCarrierValidateRefusals(t *testing.T) {
	cases := []struct {
		name string
		mut  func(p *Profile)
		want string
	}{
		{"no paths", func(p *Profile) { p.Endpoints[0].Carrier.Paths = nil }, "no paths"},
		{"self", func(p *Profile) { p.Endpoints[0].Carrier.Paths = []string{"ca"} }, "cannot carry itself"},
		{"missing", func(p *Profile) { p.Endpoints[0].Carrier.Paths = []string{"ghost"} }, "does not resolve"},
		{"twice", func(p *Profile) { p.Endpoints[0].Carrier.Paths = []string{"ru1", "ru1"} }, "listed twice"},
		{"direct as path", func(p *Profile) { p.Endpoints[0].Carrier.Paths = []string{"direct"} }, "not a tunnel"},
		{"disabled path", func(p *Profile) { p.Endpoints[1].Enabled = false }, "is disabled"},
		{"cycle", func(p *Profile) { p.Endpoints[1].Carrier = &Carrier{Paths: []string{"ca"}} }, "cycle"},
		{"two levels", func(p *Profile) { p.Endpoints[1].Carrier = &Carrier{Paths: []string{"nl"}} }, "one level only"},
		{"private path", func(p *Profile) { p.Endpoints[2].Params["endpoint_ip"] = "10.0.0.6" }, "private address"},
		{"cgnat path", func(p *Profile) { p.Endpoints[2].Params["endpoint_ip"] = "100.64.3.4" }, "private address"},
		{"not wg tunnel", func(p *Profile) { p.Endpoints[0].Protocol = ProtoVLESS }, "WireGuard or AmneziaWG tunnel"},
		{"not wg path", func(p *Profile) {
			p.Endpoints[1] = Endpoint{ID: "ru1", Name: "ru1", Engine: EngineExternal, Protocol: "openvpn",
				Params: map[string]any{"interface": "ovpn0"}, Enabled: true}
		}, "not a WireGuard or AmneziaWG tunnel"},
		{"hostname path", func(p *Profile) { p.Endpoints[2].Params["endpoint_ip"] = "nl.example" }, "host name"},
		{"hostname tunnel", func(p *Profile) { p.Endpoints[0].Params["endpoint_ip"] = "ca.example" }, "needs an IPv4 server"},
		{"retry under quarantine", func(p *Profile) { p.Endpoints[0].Carrier.Retry = 600 }, "shorter than the quarantine"},
		{"bad probe", func(p *Profile) { p.Endpoints[0].Carrier.Probe = "ca.example" }, "not an IP"},
		{"retry low", func(p *Profile) { p.Endpoints[0].Carrier.Retry = 5 }, "retry 5 out of range"},
		{"retry negative", func(p *Profile) { p.Endpoints[0].Carrier.Retry = -1 }, "retry -1 out of range"},
		{"quarantine high", func(p *Profile) { p.Endpoints[0].Carrier.Quarantine = 999999 }, "quarantine 999999 out of range"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := carrierProfile()
			// Params maps are shared by the fixture constructor only per call, so mutating is safe.
			c.mut(&p)
			err := p.Validate()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error containing %q", err, c.want)
			}
		})
	}
}

func TestCarrierRefErrorsAreTyped(t *testing.T) {
	p := carrierProfile()
	p.Endpoints[0].Carrier.Paths = []string{"ghost"}
	var ur *UnresolvedRefError
	if err := p.Validate(); !errors.As(err, &ur) || ur.ID != "ca" || ur.Target != "ghost" {
		t.Fatalf("want UnresolvedRefError for ca->ghost, got %v", err)
	}
	p = carrierProfile()
	p.Endpoints[2].Enabled = false
	var dr *DisabledRefError
	if err := p.Validate(); !errors.As(err, &dr) || dr.Target != "nl" {
		t.Fatalf("want DisabledRefError for nl, got %v", err)
	}
	// A disabled tunnel may name a disabled path: a draft, not a broken Apply.
	p.Endpoints[0].Enabled = false
	if err := p.Validate(); err != nil {
		t.Fatalf("disabled tunnel with a disabled path refused: %v", err)
	}
}

// The real target: adopted KeeneticOS tunnels exactly as discovery stores them (protocol amneziawg, no
// peer address because `show interface` prints none), and an older record with no protocol at all.
func TestCarrierAdoptedNativeTunnels(t *testing.T) {
	adopted := func(id, ndm string, proto Protocol) Endpoint {
		return Endpoint{ID: id, Name: id, Engine: EngineExternal, Protocol: proto, Owner: OwnerExternal,
			Params:  map[string]any{"interface": "nwg" + strings.TrimPrefix(ndm, "Wireguard"), "ndm_name": ndm, "discovered": true, "source": "ndm"},
			Enabled: true}
	}
	ca := adopted("external-nwg20", "Wireguard20", ProtoAmneziaWG)
	ca.Carrier = &Carrier{Paths: []string{"external-nwg0", "external-nwg1", "external-nwg4"}, Direct: true}
	p := Profile{Endpoints: []Endpoint{ca, adopted("external-nwg0", "Wireguard0", ProtoAmneziaWG),
		adopted("external-nwg1", "Wireguard1", ""), adopted("external-nwg4", "Wireguard4", ProtoWireGuard)}}
	if err := p.Validate(); err != nil {
		t.Fatalf("adopted cascade refused: %v", err)
	}
	p.Endpoints[2].Params = map[string]any{"interface": "ovpn0"}
	if err := p.Validate(); err == nil {
		t.Fatal("an external tunnel with no protocol and no WireGuard name accepted as a carrier")
	}
}

func TestCarrierDefaults(t *testing.T) {
	var c *Carrier
	if c.RetryS() != 1800 || c.QuarantineS() != 900 {
		t.Fatal("nil carrier defaults")
	}
	c = &Carrier{Retry: 120, Quarantine: 60}
	if c.RetryS() != 120 || c.QuarantineS() != 60 {
		t.Fatal("explicit timers ignored")
	}
}
