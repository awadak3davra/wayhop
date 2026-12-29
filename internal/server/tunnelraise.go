package server

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"time"

	"wayhop/internal/nativeplan"
	"wayhop/internal/platform"
)

// tunnelRaise notices a tunnel WayHop made in OpenWrt's network configuration whose device is gone or
// switched off while the network service still calls the tunnel up. Something else on the router did that
// (`ip link`, another VPN tool, an unloaded kernel module takes every device of its kind along), or the
// device was never switched on. The service looks at the device only when it starts a tunnel, and an Apply
// of an unchanged configuration has nothing to write, so the tunnel stayed dead until someone ran ifup.
// Used under applyMu.
type tunnelRaise struct {
	seen map[string]*downTunnel // by interface
}

type downTunnel struct {
	since time.Time // first look at which the device was down; zero: it is up
	asked time.Time // when the service was last asked to start it
	times int
	owed  bool // stopped by WayHop, which owes it a start (owedMark)
}

// owedMark outlives the daemon, not the router: the service starts every tunnel when the router does. Without
// it a daemon restarted between the stop and the start took the tunnel for one its owner had stopped. A removal
// that stopped the tunnel and went no further leaves the mark too (applyopenwrt.go).
func owedMark(iface string) string { return filepath.Join(fastDNSRunDir, "owed-"+iface) }

func setOwed(iface string) {
	err := os.MkdirAll(fastDNSRunDir, 0o700)
	if err == nil {
		err = os.WriteFile(owedMark(iface), nil, 0o600)
	}
	if err != nil {
		log.Printf("tunnel %s: %v", iface, err)
	}
}

func clearOwed(iface string) {
	if err := os.Remove(owedMark(iface)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("tunnel %s: %v", iface, err)
	}
}

func isOwed(iface string) bool {
	_, err := os.Lstat(owedMark(iface))
	return err == nil
}

const (
	// tunnelRaiseGrace leaves a tunnel that is being set up alone: seen down at two ticks.
	tunnelRaiseGrace = 20 * time.Second
	// tunnelRaisePause is between two tries for one tunnel, doubled after each up to tunnelRaiseMax.
	tunnelRaisePause = 5 * time.Minute
	tunnelRaiseMax   = time.Hour
)

// pause is how long after the last try the next one waits.
func (t *downTunnel) pause() time.Duration {
	if t.owed && t.times < 5 {
		return 0 // WayHop itself stopped it: at the next look
	}
	d := tunnelRaisePause
	for i := 1; i < t.times && d < tunnelRaiseMax; i++ {
		d *= 2
	}
	if d > tunnelRaiseMax {
		return tunnelRaiseMax
	}
	return d
}

// raiseTunnels starts such tunnels of the applied plan again. One the owner stopped (ifdown, Stop in the
// router's panel) stays stopped: the service then says it is not to be started by itself.
func (s *Server) raiseTunnels(ctx context.Context, plan *nativeplan.Plan) {
	up := s.tableIO().up
	if plan == nil || plan.Platform != platform.OpenWrt || up == nil {
		return
	}
	now, seen := time.Now(), map[string]*downTunnel{}
	for _, p := range plan.OpenWrt {
		t := s.tunnelRaise.seen[p.Iface]
		if up(p.Iface) {
			clearOwed(p.Iface)
			if t != nil && !t.asked.IsZero() && now.Sub(t.asked) < tunnelRaiseMax {
				seen[p.Iface] = t // one that keeps going down is not started every minute
				t.since, t.owed = time.Time{}, false
			}
			continue
		}
		if t == nil {
			t = &downTunnel{}
		}
		t.owed = t.owed || isOwed(p.Iface)
		seen[p.Iface] = t
		if t.since.IsZero() {
			t.since = now
			continue
		}
		if now.Sub(t.since) < tunnelRaiseGrace || !t.asked.IsZero() && now.Sub(t.asked) < t.pause() {
			continue
		}
		if !t.owed && !s.serviceCallsUp(ctx, p.Iface) {
			continue
		}
		t.asked, t.times = now, t.times+1
		why := "its device is off or gone while the network service calls it up"
		if t.owed {
			why = "WayHop stopped it and has not started it since"
		}
		log.Printf("tunnel %s: %s; starting it again", p.Iface, why)
		if err := s.restartTunnel(ctx, p.Iface, t); err != nil {
			log.Printf("tunnel %s: could not be started again: %v", p.Iface, err)
		}
	}
	s.tunnelRaise.seen = seen
}

// restartTunnel asks the service to stop the tunnel and start it: a start alone does nothing for one it
// calls up. Not ifup, which first makes the service read its whole configuration anew.
func (s *Server) restartTunnel(ctx context.Context, iface string, t *downTunnel) error {
	if !t.owed {
		setOwed(iface)
		if _, err := s.askInterface(ctx, iface, "down"); err != nil {
			clearOwed(iface)
			return err
		}
		t.owed = true
	}
	if _, err := s.askInterface(ctx, iface, "up"); err != nil {
		return err
	}
	t.owed = false
	clearOwed(iface)
	return nil
}

// serviceCallsUp reports whether netifd believes the tunnel runs and is meant to.
func (s *Server) serviceCallsUp(ctx context.Context, iface string) bool {
	out, err := s.askInterface(ctx, iface, "status")
	var st netifdStatus
	return err == nil && json.Unmarshal([]byte(out), &st) == nil && st.Up && st.Autostart && !st.Pending
}

func (s *Server) askInterface(ctx context.Context, iface, method string) (string, error) {
	run := s.wanRun
	if run == nil {
		run = runWANCommand
	}
	arg, err := json.Marshal(map[string]string{"interface": iface})
	if err != nil {
		return "", err
	}
	return run(ctx, "ubus", "call", "network.interface", method, string(arg))
}
