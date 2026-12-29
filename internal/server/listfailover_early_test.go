package server

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/failover"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// linkRig runs the loop over a router of two tunnels, nwg3 and nwg5 (failoverProfile), and does to the
// table what the kernel does when a tunnel's device goes down.
type linkRig struct {
	t      *testing.T
	s      *Server
	turned chan string
	table  int
	mu     sync.Mutex
	down   map[string]bool
	held   string        // the group's table
	wrote  []string      // every device put into it, "?" for a measurement
	slow   chan struct{} // when set, a measurement waits for it
	unread int           // how many reads of the tables fail
}

func newLinkRig(t *testing.T) *linkRig {
	t.Helper()
	r := &linkRig{t: t, turned: make(chan string, 16), down: map[string]bool{}, held: "nwg3"}
	s, plan := appliedFailoverServer(t, failoverProfile(), failoverProfile(), &fakeTables{})
	r.s, r.table = s, egressTable(t, plan, "grp")
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.monitor = healthWith(t, []string{"m1", "m2"}, "spare")
	s.routeTables = &routeTableIO{
		read: func(context.Context, bool) (string, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.unread > 0 {
				r.unread--
				return "", errString("ip: exit 1")
			}
			out := "default dev awg0 scope link table " + itoa(egressTable(t, plan, "nl")) + "\n"
			if r.held != "" {
				out += fmt.Sprintf("default dev %s scope link table %d\n", r.held, r.table)
			}
			return out, nil
		},
		write: func(_ context.Context, _ bool, iface string, table int) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			if table == r.table {
				r.held, r.wrote = iface, append(r.wrote, iface)
			}
			return nil
		},
		up: func(iface string) bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return !r.down[iface]
		},
		probe: func(context.Context, []failover.ProbeKey) map[failover.ProbeKey]failover.ProbeResult {
			r.mu.Lock()
			r.wrote = append(r.wrote, "?")
			slow := r.slow
			r.mu.Unlock()
			if slow != nil {
				<-slow
			}
			return nil
		},
	}
	s.listFailoverTick(context.Background()) // as at any time before: the elector knows the group
	r.wrote = nil

	oldTurned, oldSettle, oldReturn := linksTurned, linkSettle, linkReturn
	linkSettle, linkReturn = 10*time.Millisecond, 400*time.Millisecond
	linksTurned = func(context.Context, func(string) bool) <-chan string { return r.turned }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.listFailoverLoop(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		linksTurned, linkSettle, linkReturn = oldTurned, oldSettle, oldReturn
	})
	return r
}

func (r *linkRig) turn(dev string, up bool) {
	r.mu.Lock()
	r.down[dev] = !up
	if !up && r.held == dev {
		r.held = "" // the kernel drops the routes through it
	}
	r.turned <- dev // before anybody can see the device's new state
	r.mu.Unlock()
}

// expect waits until the loop did what want lists, and then that it does no more.
func (r *linkRig) expect(what, want string) {
	r.t.Helper()
	got := ""
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end) && len(got) < len(want); time.Sleep(5 * time.Millisecond) {
		r.mu.Lock()
		got = strings.Join(r.wrote, " ")
		r.mu.Unlock()
	}
	time.Sleep(60 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	if got = strings.Join(r.wrote, " "); got != want {
		r.t.Fatalf("%s: %q, want %q", what, got, want)
	}
	r.wrote = nil
}

func (r *linkRig) switches() (out []string) {
	for _, e := range r.s.monitor.Events(50) {
		if e.Kind == "switch" {
			out = append(out, e.From+">"+e.To)
		}
	}
	return out
}

// A tunnel's device that goes down takes its table's route along, and the list's traffic then has no way
// out, or the provider's. The loop found that at its 20 s tick only, and measured before it put a route in.
func TestListFailoverLoop_ActsOnATunnelsDevice(t *testing.T) {
	t.Run("restarted", func(t *testing.T) {
		r := newLinkRig(t)
		r.turn("nwg3", false)
		time.Sleep(50 * time.Millisecond)
		r.turn("nwg3", true)
		r.expect("the tunnel came back", "nwg3 ?")
		if got := r.switches(); len(got) != 0 {
			t.Errorf("a restart was told as a switch: %v", got)
		}
	})
	t.Run("down", func(t *testing.T) {
		r := newLinkRig(t)
		start := time.Now()
		r.turn("nwg3", false)
		r.expect("the other member, before anything is measured", "nwg5 ?")
		if took := time.Since(start); took < linkReturn {
			t.Errorf("moved after %v: a tunnel that is being restarted gets %v", took, linkReturn)
		}
		if got := strings.Join(r.switches(), " "); got != "m1>m2" {
			t.Errorf("switches told: %q, want m1>m2", got)
		}
	})
	t.Run("down while a tick is measuring", func(t *testing.T) {
		r := newLinkRig(t)
		slow := make(chan struct{})
		r.mu.Lock()
		r.slow = slow
		r.mu.Unlock()
		r.turn("nwg5", true) // asks for a tick
		r.expect("a tick", "?")
		r.turn("nwg3", false)
		r.expect("the route does not wait for that tick", "nwg5")
		r.mu.Lock()
		r.slow = nil
		r.mu.Unlock()
		close(slow)
		r.expect("the tick after it", "?")
	})
	t.Run("the tables cannot be read at first", func(t *testing.T) {
		r := newLinkRig(t)
		r.mu.Lock()
		r.unread = 2
		r.mu.Unlock()
		r.turn("nwg3", false)
		r.expect("asked again", "nwg5 ?")
	})
	t.Run("both down, one back", func(t *testing.T) {
		r := newLinkRig(t)
		r.turn("nwg5", false)
		r.turn("nwg3", false)
		r.expect("nothing to route into", "?")
		r.turn("nwg5", true)
		r.expect("the one that came back", "nwg5 ?")
	})
	t.Run("flapping", func(t *testing.T) {
		r := newLinkRig(t)
		for range 2 * exitDevicePasses {
			r.turn("nwg3", true)
			time.Sleep(60 * time.Millisecond)
		}
		r.expect("as many passes as one tick allows", strings.TrimSpace(strings.Repeat("? ", exitDevicePasses)))
	})
}

// A device that is seen up has often said so already: that word must not ask for a second pass.
func TestAwaitLinksTakesTheWordsOfWhatItSaw(t *testing.T) {
	turned := make(chan string, 4)
	looks := 0
	s := &Server{routeTables: &routeTableIO{up: func(string) bool {
		if looks++; looks == 1 {
			turned <- "nwg3"
		}
		return true
	}}}
	oldSettle := linkSettle
	linkSettle = time.Millisecond
	defer func() { linkSettle = oldSettle }()
	s.awaitLinks(context.Background(), "nwg3", turned)
	if looks != 2 || len(turned) != 0 {
		t.Errorf("%d looks, %d words left", looks, len(turned))
	}
}

// While an Apply holds the routing a pass stands aside and says so, and the loop asks again.
func TestListFailoverPassSaysItStoodAside(t *testing.T) {
	s, _ := appliedFailoverServer(t, failoverProfile(), failoverProfile(), &fakeTables{})
	pass := func() bool { return s.listFailoverPass(context.Background(), false) }
	if !pass() {
		t.Error("nothing in the way, yet it says it stood aside")
	}
	s.applyMu.Lock()
	if pass() {
		t.Error("an Apply holds the lock, yet it says it looked")
	}
	s.applyMu.Unlock()
	s.applyInProgress.Store(true)
	if pass() {
		t.Error("an Apply is running, yet it says it looked")
	}
}

func TestIsExitDevice(t *testing.T) {
	s, plan := appliedFailoverServer(t, failoverProfile(), failoverProfile(), &fakeTables{})
	plan.Egresses = append(plan.Egresses, pbr.Egress{Tag: "wan2", Kind: pbr.EgressInterface, Iface: "eth1"}) // no connection's device
	for dev, want := range map[string]bool{"eth1": true, "nwg3": true, "nwg5": true, "awg0": true, "br-lan": false, "": false} {
		if got := s.isExitDevice(dev); got != want {
			t.Errorf("%q: %v, want %v", dev, got, want)
		}
	}
	s.applyState.rec.Committed = nil
	if s.isExitDevice("nwg3") {
		t.Error("nothing applied, yet the device is an exit")
	}
}
