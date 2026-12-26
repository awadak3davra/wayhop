package generator

import (
	"slices"
	"testing"

	"wayhop/internal/model"
)

// A group under a kill switch held "direct" as a member in the core's config, and the core took it like any
// other: the fastest one is the provider's own connection.
func TestKillSwitchedGroupHasNoDirectMember(t *testing.T) {
	members := func(p *model.Profile) (map[string][]string, error) {
		res, err := Generate(p, Options{})
		if err != nil {
			return nil, err
		}
		out := map[string][]string{}
		for _, ob := range res.Config["outbounds"].([]map[string]any) {
			if m, ok := ob["outbounds"].([]string); ok {
				out[ob["tag"].(string)] = m
			}
		}
		return out, nil
	}
	base := func() *model.Profile {
		return &model.Profile{
			Endpoints: []model.Endpoint{{ID: "nl", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Enabled: true, Server: "192.0.2.10", Port: 443,
				Params: map[string]any{"uuid": "11111111-1111-1111-1111-111111111111"}}},
			Groups: []model.Group{
				{ID: "outer", Type: model.GroupURLTest, Members: []string{"inner", "nl"}},
				{ID: "inner", Type: model.GroupFallback, Members: []string{"nl", "direct"}},
				{ID: "other", Type: model.GroupURLTest, Members: []string{"nl", "direct"}},
			},
			Rules: []model.Rule{{ID: "r", Outbound: "outer", DomainSuffix: []string{"example.com"}}, {ID: "o", Outbound: "other", DomainSuffix: []string{"example.org"}}},
		}
	}
	for _, c := range []struct {
		name         string
		outer, inner bool
		wantInDirect bool
	}{{"no kill switch", false, false, true}, {"its own", false, true, false}, {"of the group above", true, false, false}} {
		p := base()
		p.Groups[0].KillSwitch, p.Groups[1].KillSwitch = c.outer, c.inner
		got, err := members(p)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(got["inner"], "direct") != c.wantInDirect || !slices.Contains(got["inner"], "nl") {
			t.Errorf("%s: inner has %v", c.name, got["inner"])
		}
		if !slices.Contains(got["other"], "direct") {
			t.Errorf("%s: a group no kill switch covers lost its direct member: %v", c.name, got["other"])
		}
		if len(p.Groups[1].Members) != 2 {
			t.Errorf("%s: the profile itself was changed", c.name)
		}
	}
	p := base()
	p.Groups[1].KillSwitch, p.Groups[1].Members = true, []string{"direct"}
	p.Rules = p.Rules[1:] // and nothing uses it: refusing it stopped every Apply, the unattended ones too
	res, err := Generate(p, Options{})
	if err != nil {
		t.Fatalf("a kill-switched group with nothing but direct: %v", err)
	}
	for _, ob := range res.Config["outbounds"].([]map[string]any) {
		if ob["tag"] == "inner" && (ob["type"] != "socks" || ob["server"] != "127.0.0.1" || ob["server_port"] != 1) {
			t.Errorf("what is sent to it may leave: %v", ob)
		}
		if m, _ := ob["outbounds"].([]string); ob["tag"] == "outer" && !slices.Equal(m, []string{"inner", "nl"}) {
			t.Errorf("the group above lost a member: %v", m)
		}
	}
}
