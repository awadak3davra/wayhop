package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"wayhop/internal/netvpn"
	"wayhop/internal/platform"
)

// raiseRig is an OpenWrt router with two tunnels WayHop made, wr_a and wr_b, and a network service that
// writes down what it is asked.
type raiseRig struct {
	t      *testing.T
	s      *Server
	down   map[string]bool
	status string
	fail   map[string]bool // by method
	asked  []string
}

func newRaiseRig(t *testing.T) *raiseRig {
	t.Helper()
	dir := fastDNSRunDir
	fastDNSRunDir = t.TempDir()
	t.Cleanup(func() { fastDNSRunDir = dir })
	r := &raiseRig{t: t, down: map[string]bool{}, status: `{"up":true,"pending":false,"autostart":true}`, fail: map[string]bool{}}
	s, _ := applytest_server(t)
	m := applytest_materialization(ExecutionEnsurePresent, ExecutionEnsureAbsent, ExecutionEnsureAbsent, true)
	m.nativeTarget().OpenWrt = []netvpn.Plan{{Iface: "wr_a"}, {Iface: "wr_b"}}
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 1, Materialization: *m})
	s.routeTables = &routeTableIO{up: func(iface string) bool { return !r.down[iface] }}
	s.wanRun = func(_ context.Context, name string, args ...string) (string, error) {
		var arg struct{ Interface string }
		if name != "ubus" || len(args) != 4 || args[0] != "call" || args[1] != "network.interface" || json.Unmarshal([]byte(args[3]), &arg) != nil {
			t.Fatalf("ran %s %q", name, args)
		}
		r.asked = append(r.asked, args[2]+" "+arg.Interface)
		if r.fail[args[2]] {
			return "", errors.New("exit status 9")
		}
		return r.status, nil
	}
	r.s = s
	return r
}

// tick lets d pass, runs the loop's pass and checks what the service was asked.
func (r *raiseRig) tick(d time.Duration, want ...string) {
	r.t.Helper()
	for _, t := range r.s.tunnelRaise.seen {
		if !t.since.IsZero() {
			t.since = t.since.Add(-d)
		}
		if !t.asked.IsZero() {
			t.asked = t.asked.Add(-d)
		}
	}
	r.asked = nil
	r.s.reconcileKernelPlane(context.Background())
	if got := strings.Join(r.asked, ", "); got != strings.Join(want, ", ") {
		r.t.Errorf("asked %q, want %q", got, strings.Join(want, ", "))
	}
}

// A tunnel whose device something else on the router took away or switched off: netifd keeps calling it up
// and an Apply has nothing to change, so it stayed dead until someone ran ifup.
func TestTunnelWithItsDeviceDownIsStartedAgain(t *testing.T) {
	const second = time.Second
	restart := []string{"status wr_a", "down wr_a", "up wr_a"}

	t.Run("started once it stays down, then less and less often", func(t *testing.T) {
		r := newRaiseRig(t)
		r.tick(30 * second)
		r.down["wr_a"] = true
		r.tick(30 * second)           // perhaps it is only being set up
		r.tick(10 * second)           // a look between two ticks
		r.tick(30*second, restart...) // now
		r.tick(30 * second)           // the service had no time yet
		r.tick(5*time.Minute, restart...)
		r.tick(6 * time.Minute)
		r.tick(5*time.Minute, restart...)
		for range 60 {
			r.tick(time.Hour, restart...)
		}
		r.tick(50 * time.Minute)
	})
	t.Run("a short outage is nobody's business", func(t *testing.T) {
		r := newRaiseRig(t)
		r.down["wr_b"] = true
		r.tick(0)
		r.down["wr_b"] = false
		r.tick(30 * second)
		r.down["wr_b"] = true
		r.tick(30 * second)
		r.tick(30*second, "status wr_b", "down wr_b", "up wr_b")
	})
	t.Run("one that goes down again and again", func(t *testing.T) {
		r := newRaiseRig(t)
		r.down["wr_a"] = true
		r.tick(0)
		r.tick(30*second, restart...)
		r.down["wr_a"] = false
		r.tick(30 * second)
		r.down["wr_a"] = true
		r.tick(30 * second)
		r.tick(30 * second)
		r.tick(5*time.Minute, restart...)
		r.down["wr_a"] = false
		r.tick(50 * time.Minute)
		r.down["wr_a"] = true
		r.tick(30 * second) // down for the first time since
		r.tick(30*second, restart...)
	})
	t.Run("stopped by its owner, or not up in the service's eyes either", func(t *testing.T) {
		for _, status := range []string{
			`{"up":false,"pending":false,"autostart":false}`, // ifdown
			`{"up":true,"pending":false,"autostart":false}`,
			`{"up":false,"pending":true,"autostart":true}`, // being set up: the service tries by itself
			`{"up":true,"pending":true,"autostart":true}`,
			`{"up":false,"pending":false,"autostart":true}`,
			`not found`, ``,
		} {
			r := newRaiseRig(t)
			r.down["wr_a"], r.status = true, status
			r.tick(0)
			r.tick(30*second, "status wr_a")
			r.status = `{"up":true,"pending":false,"autostart":true}`
			r.tick(30*second, restart...) // asking alone did not count as a try
		}
	})
	t.Run("stopped, and the start did not go through", func(t *testing.T) {
		r := newRaiseRig(t)
		r.down["wr_a"], r.fail["up"] = true, true
		r.tick(0)
		r.tick(30*second, restart...)
		r.status = `{"up":false,"pending":false,"autostart":false}` // what WayHop's own stop left behind
		for range 4 {
			r.tick(30*second, "up wr_a")
		}
		r.tick(30 * second) // five times is enough for every look
		r.fail["up"] = false
		r.tick(time.Hour, "up wr_a")
		r.tick(30 * second)
	})
	t.Run("the stop was refused", func(t *testing.T) {
		r := newRaiseRig(t)
		r.down["wr_a"], r.fail["down"] = true, true
		r.tick(0)
		r.tick(30*second, "status wr_a", "down wr_a")
		r.tick(30 * second)
	})
	t.Run("not on another platform, not in the demo", func(t *testing.T) {
		r := newRaiseRig(t)
		r.down["wr_a"] = true
		r.s.supervisedBaseline().Materialization.nativeTarget().Platform = platform.Keenetic
		r.tick(0)
		r.tick(30 * second)
		r = newRaiseRig(t)
		r.down["wr_a"] = true
		r.tick(0)
		off := *r.s.cfg
		off.Demo = true
		r.s.cfg = &off
		r.tick(30 * second)
	})
}

// A daemon restarted between the stop and the start still owes the tunnel its start. One the owner stopped is
// left alone, also after WayHop once restarted it.
func TestTunnelOwedAStartGetsItFromTheNextDaemon(t *testing.T) {
	const second = time.Second
	r := newRaiseRig(t)
	r.down["wr_a"], r.fail["up"] = true, true
	r.tick(0)
	r.tick(30*second, "status wr_a", "down wr_a", "up wr_a")
	r.s.tunnelRaise.seen, r.fail["up"] = nil, false // the next daemon
	r.status = `{"up":false,"pending":false,"autostart":false}`
	r.tick(0)
	r.tick(30*second, "up wr_a")
	r.s.tunnelRaise.seen = nil
	r.tick(0)
	r.tick(30*second, "status wr_a")

	// The start went through on its own after the daemon died: nothing is owed any more.
	setOwed("wr_a")
	r.down["wr_a"] = false
	r.tick(30 * second)
	r.s.tunnelRaise.seen, r.down["wr_a"] = nil, true
	r.tick(0)
	r.tick(30*second, "status wr_a")

	// The Start button's own stop, whose start did not go through, is made good as well.
	setOwed("wr_a")
	r.tick(60*second, "up wr_a")
	r.s.tunnelRaise.seen = nil

	// A stop the service refused owes nothing either.
	r.status, r.fail["down"] = `{"up":true,"pending":false,"autostart":true}`, true
	r.s.tunnelRaise.seen = nil
	r.tick(0)
	r.tick(30*second, "status wr_a", "down wr_a")
	if isOwed("wr_a") {
		t.Error("a tunnel that was not stopped is owed a start")
	}
}
