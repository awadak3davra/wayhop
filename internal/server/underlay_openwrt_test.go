package server

import (
	"context"
	"errors"
	"net/netip"
	"slices"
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

// fakeWANRouter is the kernel's list of host routes to one server, the one in use first, and an `ip` in
// front of it. busybox: `ip route show` ignores `proto` and prints none.
type fakeWANRouter struct {
	cmds    []string
	routes  []fakeWANRoute
	fail    bool
	busybox bool
}

type fakeWANRoute struct{ via, dev, proto, metric string }

// netifdRoute is the host route netifd keeps to the server of a tunnel it runs.
var netifdRoute = fakeWANRoute{via: "192.0.2.254", dev: "wan", proto: "static"}

// ours is the device of the first of our routes, "" without one.
func (f *fakeWANRouter) ours() string {
	for _, r := range f.routes {
		if r.proto == wanRouteProto {
			return r.dev
		}
	}
	return ""
}

func (f *fakeWANRouter) fib(netip.Addr) (fibRoute, error) {
	if len(f.routes) == 0 {
		return fibRoute{Proto: 3, Dev: "wan"}, nil // the default route
	}
	if f.routes[0].proto == wanRouteProto {
		return fibRoute{Proto: wanRouteProtoNr, Dev: f.routes[0].dev}, nil
	}
	return fibRoute{Proto: 4, Dev: f.routes[0].dev}, nil
}

func (f *fakeWANRouter) change(args []string) (string, error) {
	at := map[string]string{}
	for i := 3; i+1 < len(args); i += 2 {
		at[args[i]] = args[i+1]
	}
	r := fakeWANRoute{via: at["via"], dev: at["dev"], proto: at["proto"], metric: at["metric"]}
	if args[1] == "prepend" {
		if slices.Contains(f.routes, r) {
			return "RTNETLINK answers: File exists", errors.New("exit 2")
		}
		f.routes = append([]fakeWANRoute{r}, f.routes...)
		return "", nil
	}
	for i, h := range f.routes {
		if (r.via == "" || r.via == h.via) && (r.dev == "" || r.dev == h.dev) &&
			(r.metric == "" || r.metric == h.metric) && r.proto == h.proto {
			f.routes = slices.Delete(f.routes, i, i+1)
			return "", nil
		}
	}
	return "RTNETLINK answers: No such process", errors.New("exit 2")
}

func (f *fakeWANRouter) run(_ context.Context, name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, line)
	switch {
	case f.fail:
		return "RTNETLINK answers: Operation not permitted", errors.New("exit 2")
	case name == "ubus":
		return wanDumpFixture, nil
	case strings.HasPrefix(line, "ip route prepend"), strings.HasPrefix(line, "ip route del"):
		return f.change(args)
	case strings.HasPrefix(line, "ip -4 route show"):
		var b strings.Builder
		for _, r := range f.routes {
			if !f.busybox && r.proto != wanRouteProto {
				continue
			}
			b.WriteString("203.0.113.9 via " + r.via + " dev " + r.dev)
			if r.metric != "" {
				b.WriteString(" metric " + r.metric)
			}
			b.WriteString(" \n")
		}
		return b.String(), nil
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
	s.wanRun, s.wanFIB = f.run, f.fib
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
	want := "ip route prepend 203.0.113.9/32 via 192.0.2.254 dev wan proto 77"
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

// A tunnel netifd runs has a host route of netifd's to its server, metric 0, by the channel that was the
// default when it came up. Ours had metric 1 and never carried anything: the tunnel stayed on the dead
// channel while the panel showed the other one.
func TestWANMovesATunnelNetifdRuns(t *testing.T) {
	for _, busybox := range []bool{false, true} {
		f := &fakeWANRouter{routes: []fakeWANRoute{netifdRoute, {via: "192.0.2.254", dev: "wan", proto: "77", metric: "1"}}, busybox: busybox}
		o := wanTestServer(t, f)
		ctx := context.Background()
		if cur, ok := o.Current(ctx); !ok || cur != underlay.Direct {
			t.Errorf("busybox %v: by netifd's own route the tunnel is on %q, want %q", busybox, cur, underlay.Direct)
		}
		for _, step := range []struct{ id, via string }{{"wan:wwan", "wwan0"}, {"wan:wan", "wan"}, {"wan:wan", "wan"}, {"wan:wwan", "wwan0"}} {
			if err := o.Carry(ctx, step.id); err != nil {
				t.Fatal(err)
			}
			if r, _ := f.fib(netip.Addr{}); r.Dev != step.via || r.Proto != wanRouteProtoNr {
				t.Errorf("busybox %v: after the move to %s the server is reached by %+v", busybox, step.id, r)
			}
			if cur, ok := o.Current(ctx); !ok || cur != step.id {
				t.Errorf("busybox %v: current = %q %v, want %s", busybox, cur, ok, step.id)
			}
			if len(f.routes) != 2 || !slices.Contains(f.routes, netifdRoute) {
				t.Errorf("busybox %v: routes = %+v, want ours to %s and netifd's", busybox, f.routes, step.id)
			}
		}
		// Ours to the channel asked for stands behind another of ours: it comes first again.
		f.routes = []fakeWANRoute{{via: "192.0.2.254", dev: "wan", proto: "77"}, {via: "10.64.0.1", dev: "wwan0", proto: "77"}, netifdRoute}
		if err := o.Carry(ctx, "wan:wwan"); err != nil {
			t.Fatal(err)
		}
		if f.ours() != "wwan0" || len(f.routes) != 2 {
			t.Errorf("busybox %v: routes = %+v", busybox, f.routes)
		}
		// The sweep and the way back take ours and leave netifd's, which a full tunnel cannot do without.
		o.s.sweepWANRoutes(ctx, nil)
		if !slices.Equal(f.routes, []fakeWANRoute{netifdRoute}) {
			t.Errorf("busybox %v: after the sweep: %+v", busybox, f.routes)
		}
		f.cmds = nil
		o.s.sweepWANRoutes(ctx, nil)
		if slices.ContainsFunc(f.cmds, func(c string) bool { return strings.Contains(c, " del ") }) {
			t.Errorf("busybox %v: every pass tries to delete netifd's route: %q", busybox, f.cmds)
		}
		if err := o.Carry(ctx, "wan:wwan"); err != nil {
			t.Fatal(err)
		}
		if err := o.Direct(ctx); err != nil || !slices.Equal(f.routes, []fakeWANRoute{netifdRoute}) {
			t.Errorf("busybox %v: after Direct: %v %+v", busybox, err, f.routes)
		}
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
