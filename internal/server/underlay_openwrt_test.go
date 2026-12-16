package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/underlay"
)

const wanDumpFixture = `{"interface":[
 {"interface":"lan","up":true,"proto":"static","l3_device":"br-lan","route":[]},
 {"interface":"loopback","up":true,"proto":"static","l3_device":"lo","route":[{"target":"0.0.0.0","mask":0,"nexthop":"0.0.0.0","metric":1000}]},
 {"interface":"wan","up":true,"proto":"dhcp","l3_device":"wan","route":[{"target":"0.0.0.0","mask":0,"nexthop":"192.0.2.254","metric":0}]},
 {"interface":"wwan","up":false,"proto":"qmi","l3_device":"wwan0","route":[{"target":"0.0.0.0","mask":0,"nexthop":"10.64.0.1","metric":10}]},
 {"interface":"awg1","up":true,"proto":"amneziawg","l3_device":"awg1","route":[{"target":"0.0.0.0","mask":0,"nexthop":"10.0.0.1","metric":0}]},
 {"interface":"wr_3def3b02","up":true,"proto":"amneziawg","l3_device":"wr_3def3b02","route":[{"target":"0.0.0.0","mask":0,"nexthop":"0.0.0.0","metric":0}]},
 {"interface":"guest","up":true,"proto":"static","l3_device":"br-guest","route":[{"target":"10.9.0.0","mask":16,"nexthop":"10.9.0.1"}]}
]}`

func TestParseWANUplinks(t *testing.T) {
	ups, err := parseWANUplinks([]byte(wanDumpFixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 2 || ups[0].ID != "wan:wan" || ups[0].Gateway != "192.0.2.254" || ups[1].ID != "wan:wwan" || ups[1].Up {
		t.Fatalf("uplinks = %+v", ups)
	}
	if _, err := parseWANUplinks([]byte("not json")); err == nil {
		t.Fatal("garbage parsed")
	}
}

// fakeWANRouter is the router's route table for one host route, as `ip` would keep it.
type fakeWANRouter struct {
	cmds  []string
	route string // "dev X" of our host route, "" none
	fail  bool
}

func (f *fakeWANRouter) run(_ context.Context, name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, line)
	switch {
	case f.fail:
		return "RTNETLINK answers: Operation not permitted", errors.New("exit 2")
	case name == "ubus":
		return wanDumpFixture, nil
	case strings.HasPrefix(line, "ip route replace"):
		for i, a := range args {
			if a == "dev" {
				f.route = args[i+1]
			}
		}
	case strings.HasPrefix(line, "ip route del"):
		if f.route == "" {
			return "RTNETLINK answers: No such process", errors.New("exit 2")
		}
		f.route = ""
	case strings.HasPrefix(line, "ip -4 route show"):
		if f.route != "" {
			return "203.0.113.9 via 192.0.2.254 dev " + f.route + " proto 77 metric 1\n", nil
		}
		return "", nil
	case name == "ping":
		return "2 packets received", nil
	}
	return "", nil
}

func wanTestServer(t *testing.T, f *fakeWANRouter) *openwrtWAN {
	t.Helper()
	s, _, _ := authTestServer(t)
	if err := s.store.UpsertEndpoint(model.Endpoint{ID: "t1", Name: "Tunnel", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG,
		Server: "203.0.113.9", Port: 51820, Enabled: true,
		Params:  map[string]any{"private_key": "x", "peer_public_key": "y", "local_address": "10.8.0.2/24"},
		Carrier: &model.Carrier{Paths: []string{"wan:wan", "wan:wwan"}}}); err != nil {
		t.Fatal(err)
	}
	s.wanRun = f.run
	return &openwrtWAN{s: s, tunnel: "t1", run: f.run, ups: s.wanUplinks}
}

func TestOpenWrtWANCarryDirectCurrent(t *testing.T) {
	f := &fakeWANRouter{}
	o := wanTestServer(t, f)
	ctx := context.Background()
	if cur, ok := o.Current(ctx); !ok || cur != underlay.Direct {
		t.Fatalf("start = %q %v", cur, ok)
	}
	if err := o.Carry(ctx, "wan:wan"); err != nil {
		t.Fatal(err)
	}
	want := "ip route replace 203.0.113.9/32 via 192.0.2.254 dev wan proto 77 metric 1"
	if !containsLine(f.cmds, want) {
		t.Fatalf("commands = %q", f.cmds)
	}
	if cur, _ := o.Current(ctx); cur != "wan:wan" {
		t.Fatalf("current after carry = %q", cur)
	}
	if err := o.Align(ctx, "wan:wan"); err != nil || len(f.cmds) == 0 {
		t.Fatal(err)
	}
	// A channel without a gateway now cannot be taken, and nothing is changed.
	if err := o.Carry(ctx, "wan:lte"); err == nil {
		t.Fatal("carry onto an unknown channel succeeded")
	}
	if p := o.ProbePath(ctx, "wan:wwan"); p.OK || !strings.Contains(p.Reason, "down") {
		t.Fatalf("down channel probe = %+v", p)
	}
	if p := o.ProbePath(ctx, "wan:wan"); !p.OK {
		t.Fatalf("up channel probe = %+v", p)
	}
	if p := o.ProbeTunnel(ctx); !p.OK && p.Reason == "" {
		t.Fatalf("tunnel probe = %+v", p)
	}
	if err := o.Direct(ctx); err != nil {
		t.Fatal(err)
	}
	if err := o.Direct(ctx); err != nil {
		t.Fatalf("a second Direct (no route left) = %v", err)
	}
	if cur, _ := o.Current(ctx); cur != underlay.Direct {
		t.Fatalf("current after direct = %q", cur)
	}
	f.fail = true
	if err := o.Carry(ctx, "wan:wan"); err == nil {
		t.Fatal("a refused route change reported success")
	}
}

func containsLine(lines []string, want string) bool {
	for _, l := range lines {
		if l == want {
			return true
		}
	}
	return false
}

func TestWANCarrierValidation(t *testing.T) {
	base := func(paths ...string) *model.Profile {
		return &model.Profile{Endpoints: []model.Endpoint{
			{ID: "t1", Name: "T", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Server: "203.0.113.9", Port: 1, Enabled: true,
				Params: map[string]any{"private_key": "x", "peer_public_key": "y"}, Carrier: &model.Carrier{Paths: paths}},
			{ID: "t2", Name: "U", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Server: "203.0.113.10", Port: 1, Enabled: true,
				Params: map[string]any{"private_key": "x", "peer_public_key": "y"}},
		}}
	}
	if err := base("wan:wan", "wan:wwan").Validate(); err != nil && strings.Contains(err.Error(), "carrier") {
		t.Fatalf("two channels refused: %v", err)
	}
	for _, bad := range [][]string{{"wan:wan", "t2"}, {"wan:"}, {"wan:wan", "wan:wan"}, {"wan:bad name"}} {
		err := base(bad...).Validate()
		if err == nil || !strings.Contains(err.Error(), "carrier") {
			t.Errorf("paths %q: err = %v", bad, err)
		}
	}
	p := base("wan:wan")
	if !p.Endpoints[0].Carrier.IsWANCarrier() || (&model.Carrier{Paths: []string{"t2"}}).IsWANCarrier() {
		t.Fatal("IsWANCarrier")
	}
	if got := underlayWanted(p, true); len(got) != 1 || got[0].Paths[0].Name != "wan" {
		t.Fatalf("wanted (wan) = %+v", got)
	}
	if got := underlayWanted(p, false); len(got) != 0 {
		t.Fatalf("wanted (tunnels) = %+v", got)
	}
}
