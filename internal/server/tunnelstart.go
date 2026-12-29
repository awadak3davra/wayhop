package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"wayhop/internal/failover"
	"wayhop/internal/nativeplan"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// Where the traffic of an exit that does not work goes meanwhile, and the way back for a tunnel stopped on
// the router.
//
// A dead server leaves the tunnel's device in the exit's table: the packets go into it and vanish, and the
// sites do not open. A tunnel whose device is gone (stopped in the router's own panel, or not able to start
// after the network service was restarted) leaves the table empty, the lookup falls through to the main
// table, and without a kill switch the same sites open through the provider. That is by design (routed.go);
// not saying so was not: the panel showed "No response" for both and said the traffic stops.

// exitsPast says, for each exit the applied kernel plane routes to a device, whether its traffic passes it by
// now: true when the main table takes it, false when the exit's own table still does or its kill switch
// stops it. An exit that is not in it is carried by something else, and nothing is known here.
func (s *Server) exitsPast(units []failover.UnitState) map[string]bool {
	base := s.runningBaseline()
	if base == nil || s.config().Demo || s.routingIsOff() {
		return nil
	}
	plan, up := base.Materialization.kernelPlan(), s.tableIO().up
	if plan == nil || up == nil {
		return nil
	}
	// A list whose tunnels are all down may be told to give its table up (fastest, "the provider").
	cleared := map[int]bool{}
	for _, u := range units {
		cleared[u.Table] = u.List != nil && u.Current == ""
	}
	past := map[string]bool{}
	for _, e := range plan.Egresses {
		if e.Kind != pbr.EgressInterface {
			continue
		}
		held := e.FailClosed
		if !cleared[e.Table] {
			for _, d := range e.Devices() {
				held = held || up(d)
			}
		}
		past[e.Tag] = !held
	}
	return past
}

// tunnelOff reports a tunnel WayHop runs on this router whose device is off or gone while the router still has
// its way out. Without one it says nothing: the network service takes a WireGuard tunnel down with the uplink.
func (s *Server) tunnelOff(iface string) bool {
	up := s.tableIO().up
	if !strings.HasPrefix(iface, "wr_") || up == nil || up(iface) {
		return false
	}
	routes, err := os.ReadFile(kernelRoutesPath)
	return err == nil && hasWayOut(string(routes))
}

var kernelRoutesPath = "/proc/net/route"

// hasWayOut finds a default route in /proc/net/route that is not a tunnel of WayHop's own.
func hasWayOut(routes string) bool {
	for _, line := range strings.Split(routes, "\n") {
		f := strings.Fields(line)
		if len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" && !strings.HasPrefix(f[0], "wr_") {
			return true
		}
	}
	return false
}

// tunnelStartWait is how long a started tunnel's device is waited for.
var tunnelStartWait = 10 * time.Second

// handleStartTunnel (POST /api/endpoints/{id}/start) starts the tunnel WayHop made for a connection in
// OpenWrt's network configuration and that does not run. The reconcile loop leaves one its owner stopped
// alone (tunnelraise.go), and Apply has nothing to apply then, so the way back was ifup over SSH.
func (s *Server) handleStartTunnel(w http.ResponseWriter, r *http.Request) {
	id, profile := r.PathValue("id"), s.store.Profile()
	if profile.EndpointByID(id) == nil {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("connection %q does not exist", id))
		return
	}
	if s.config().Demo {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "demo": true})
		return
	}
	if !s.lockApply(r.Context()) {
		writeErr(w, http.StatusServiceUnavailable, "another Apply is still running")
		return
	}
	defer s.applyMu.Unlock()
	target, iface := s.madeTunnel(id)
	if target == nil {
		writeErr(w, http.StatusConflict, "WayHop has made no tunnel on this router for that connection")
		return
	}
	// As long as an Apply has: making a deleted tunnel again reloads the network service, and a step cut off by
	// the clock could not be undone by the same clock.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), applyDetachedTimeout)
	defer cancel()
	if err := s.startTunnel(ctx, target, iface); err != nil {
		log.Printf("tunnel %s: not started: %v", iface, err)
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	delete(s.tunnelRaise.seen, iface)
	s.handshakes.forget(id, iface) // it still says that the tunnel does not run
	log.Printf("tunnel %s: started, as asked in the panel", iface)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// madeTunnel is the applied native plan and the interface it made for a connection; nil where it made none.
func (s *Server) madeTunnel(id string) (*nativeplan.Plan, string) {
	base, iface := s.runningBaseline(), s.appliedKernelDevices()[id]
	if base == nil || iface == "" {
		return nil, ""
	}
	target := base.Materialization.nativeTarget()
	if target == nil || target.Platform != platform.OpenWrt {
		return nil, ""
	}
	for _, p := range target.OpenWrt {
		if p.Iface == iface {
			return target, iface
		}
	}
	return nil, ""
}

// startTunnel brings the tunnel's device up and waits for it. Caller holds applyMu.
func (s *Server) startTunnel(ctx context.Context, target *nativeplan.Plan, iface string) error {
	up := s.tableIO().up
	if up == nil || up(iface) {
		return nil
	}
	out, err := s.askInterface(ctx, iface, "status")
	if err != nil {
		// The network service does not know it: deleted from the configuration, or disabled there. An Apply's
		// first step makes a deleted one again, and refuses one somebody changed.
		prepare := s.productionExecOps().prepareNative
		if prepare == nil {
			return errors.New("the router's network service does not have this tunnel")
		}
		if err := prepare(ctx, *target); err != nil {
			return err
		}
	} else {
		var st netifdStatus
		_ = json.Unmarshal([]byte(out), &st)
		if err := s.restartTunnel(ctx, iface, &downTunnel{owed: !st.Up}); err != nil {
			return fmt.Errorf("the router's network service refused: %w", err)
		}
	}
	for deadline := time.Now().Add(tunnelStartWait); !up(iface); {
		if time.Now().After(deadline) {
			return errors.New(s.whyNotUp(ctx, iface))
		}
		time.Sleep(tunnelStartWait / 40)
	}
	return nil
}

// netifdStatus is what is read of `ubus call network.interface status`.
type netifdStatus struct {
	Up        bool `json:"up"`
	Pending   bool `json:"pending"`
	Autostart bool `json:"autostart"`
	Errors    []struct {
		Code string `json:"code"`
	} `json:"errors"`
}

// whyNotUp is the network service's own reasons (RESOLVE_FAILED) for a tunnel that did not start.
func (s *Server) whyNotUp(ctx context.Context, iface string) string {
	out, err := s.askInterface(ctx, iface, "status")
	if err != nil {
		return "it is disabled in the router's network settings"
	}
	var st netifdStatus
	_ = json.Unmarshal([]byte(out), &st)
	var codes []string
	for _, e := range st.Errors {
		if e.Code != "" {
			codes = append(codes, e.Code)
		}
	}
	if len(codes) == 0 {
		return "the router gives no reason"
	}
	return strings.Join(codes, ", ")
}
