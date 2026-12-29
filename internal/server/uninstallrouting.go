package server

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"wayhop/internal/keenetic"
	"wayhop/internal/platform"
)

// uninstallrouting.go is `wayhop routing-off`, which the uninstallers run with the daemon stopped.
//
// The daemon leaves its routing up across a stop, so an upgrade never drops it. Uninstall is where it
// has to go, and on KeeneticOS most of it cannot be told apart by a shell script: the policy plane's
// teardown program, the NDM routes and `ip global` ladder, the DNS page's chain are all in the apply
// record. Left behind, the netfilter.d hook re-installed the plane at NDM's next firewall rebuild and
// wayhop-policy.conf kept dnsmasq forwarding names to a resolver that no longer runs.
//
// This is the panel's own routing switch (routingOffLocked), recorded as switched off by uninstall,
// followed by what the switch keeps on purpose and uninstall does not: the tunnels WayHop made in the
// router's own configuration. On KeeneticOS those are the NDM interfaces of the applied plans' Interfaces
// blocks, its record of the slots it owns, then the save; on OpenWrt the interfaces, peers and firewall
// zone entries of the applied plans, which stayed in /etc/config with their keys, up and connected, and
// were nobody's to a WayHop installed again: it refused to touch them.
//
// A daemon that starts over such a record was installed again (resumeAfterUninstall).

// uninstallSweep removes by name what is left on OpenWrt after that: see the script's own comments.
//
//go:embed uninstallsweep.sh
var uninstallSweep string

// sweepRouter is sweepOpenWrt; a test puts its own in place, so no test run touches the machine it is on.
var sweepRouter = sweepOpenWrt

// sweepOpenWrt runs uninstallSweep. Its steps are independent and safe to repeat, so there is no
// partial state to report beyond the shell itself not running.
func sweepOpenWrt(ctx context.Context, env ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-s")
	cmd.Stdin = strings.NewReader(uninstallSweep)
	if len(env) > 0 {
		cmd.Env = append(cmd.Environ(), env...)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("remove what is left on the router: %w: %s", err, outputTail(string(out), 300))
	}
	return nil
}

// routingByUninstall: the uninstaller switched routing off (`wayhop routing-off`). routingByInstall: WayHop
// was installed again over the settings that uninstall kept, and switched it on.
const (
	routingByUninstall = "uninstall"
	routingByInstall   = "reinstall"
)

// resumeAfterUninstall switches routing back on where only the uninstaller had switched it off: a WayHop
// that starts was installed again, over settings kept for exactly that, and nobody asked for routing to
// be off. A switch-off of the operator's own from before the uninstall keeps its name and stays. false
// where it does not apply or did not work; routing is off then, with the reason on record.
func (s *Server) resumeAfterUninstall(ctx context.Context) bool {
	off := s.routingOffRecord()
	if off == nil || off.By != routingByUninstall || s.config().Demo {
		return false
	}
	for attempt := 1; attempt <= 2; attempt++ {
		if _, err := s.setRouting(ctx, true, routingByInstall); err == nil {
			return true
		}
		if attempt == 1 {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(routingBootRetry):
			}
		}
	}
	return false
}

// UninstallRouting switches WayHop's routing off as the panel does and removes the router-native
// interfaces WayHop created. startupConfigPath is the daemon's --config; the apply record lives
// beside it. Run with the daemon stopped: nothing else may apply meanwhile.
func (s *Server) UninstallRouting(ctx context.Context, startupConfigPath string) error {
	s.useApplyStateDir(filepath.Dir(startupConfigPath))
	keeneticHere := s.detectedPlatform() == platform.Keenetic && !s.config().Demo
	if keeneticHere && s.nativeOperations == nil {
		s.nativeOperations = keeneticProductionNativeOperations()
	}
	// Read before the switch: the off record keeps a Test state as its leftover, and the plans of
	// both name the interfaces to remove.
	revs := []*appliedRevision{s.liveRevision(), s.committedRevision()}
	if g := s.coreGuardRecordNow(); g != nil {
		revs = append(revs, g.Form)
	}
	if off := s.routingOffRecord(); off != nil {
		revs = append(revs, off.Leftover)
	}
	openWrtHere := s.detectedPlatform() == platform.OpenWrt && !s.config().Demo
	if openWrtHere {
		revs = append(revs, s.unfinishedApply())
	}
	var errs []error
	if _, err := s.setRouting(ctx, false, routingByUninstall); err != nil {
		errs = append(errs, err)
	}
	if keeneticHere {
		if err := s.removeCreatedNDMInterfaces(ctx, revs...); err != nil {
			errs = append(errs, err)
		}
	}
	if err := s.removePanelDNSRecords(ctx, keeneticHere); err != nil {
		errs = append(errs, err)
	}
	if openWrtHere {
		if err := s.removeCreatedOpenWrtTunnels(ctx, revs...); err != nil {
			errs = append(errs, err)
		}
		if err := sweepRouter(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// removeCreatedOpenWrtTunnels takes the tunnels the applied OpenWrt plans of revs made out of the router's
// configuration, with their peers and firewall zone entries, and the devices they put into a zone. What is
// gone already is no error, and an interface no plan made is never touched (nativeplan.UndoOpenWrt).
func (s *Server) removeCreatedOpenWrtTunnels(ctx context.Context, revs ...*appliedRevision) error {
	remove := s.productionExecOps().abortNative
	if remove == nil {
		return nil
	}
	if !s.lockApply(ctx) {
		return errors.New("an Apply is still running")
	}
	defer s.applyMu.Unlock()
	var errs []error
	for _, rev := range revs {
		if rev == nil {
			continue
		}
		target := rev.Materialization.nativeTarget()
		if target == nil || target.Platform != platform.OpenWrt {
			continue
		}
		if err := remove(ctx, *target); err != nil {
			errs = append(errs, fmt.Errorf("remove the tunnels WayHop created: %w", err))
		}
	}
	return errors.Join(errs...)
}

// removePanelDNSRecords takes the panel's names out of the router's own DNS: the hosts file on
// OpenWrt (RAM, but there until a reboot) and the saved `ip host` lines on KeeneticOS, which
// otherwise outlive WayHop for good. The public DuckDNS record is the operator's and is left alone.
func (s *Server) removePanelDNSRecords(ctx context.Context, keenetic bool) error {
	p := s.panelACMEState()
	var errs []error
	if _, err := p.hosts.sync(nil, nil); err != nil {
		errs = append(errs, err)
	}
	if keenetic && !p.ndm.idle() {
		if _, err := p.ndm.sync(ctx, nil, nil); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// removeCreatedNDMInterfaces removes the NDM interfaces the applied Keenetic plans of revs created
// that are still in the running config, then saves it. Interfaces no plan names are never touched.
func (s *Server) removeCreatedNDMInterfaces(ctx context.Context, revs ...*appliedRevision) error {
	adapter := s.productionKeeneticAdapter()
	if adapter == nil || adapter.readConfig == nil {
		return errExactKeeneticUnavailable
	}
	if !s.lockApply(ctx) {
		return errors.New("an Apply is still running")
	}
	defer s.applyMu.Unlock()
	running, err := adapter.readConfig(ctx)
	if err != nil {
		return fmt.Errorf("the router's running configuration could not be read: %w", err)
	}
	plan := createdNDMInterfaces(running, revs...)
	if plan == nil {
		return nil
	}
	if err := adapter.cleanupEach(ctx, plan, true); err != nil {
		return fmt.Errorf("remove the tunnels WayHop created: %w", err)
	}
	if _, err := adapter.runner.ParseBatch(ctx, []string{exactKeeneticSaveCommand}); err != nil {
		return fmt.Errorf("%w: the configuration could not be saved", errExactKeeneticApply)
	}
	log.Printf("uninstall: removed the tunnels WayHop created: %v", keenetic.CreatedInterfaces(plan))
	return nil
}

// createdNDMInterfaces is a plan holding only the interface blocks the applied Keenetic plans of revs
// created that running still has, each once; nil when there are none. No routes and no ladder: the
// routing switch removed those, and an interface the router owns is never in Interfaces.
func createdNDMInterfaces(running string, revs ...*appliedRevision) *keenetic.Plan {
	seen := map[string]bool{}
	var blocks [][]string
	for _, rev := range revs {
		if rev == nil {
			continue
		}
		target := rev.Materialization.nativeTarget()
		if target == nil || target.Platform != platform.Keenetic || target.Keenetic == nil {
			continue
		}
		for _, block := range target.Keenetic.Interfaces {
			names := keenetic.CreatedInterfaces(&keenetic.Plan{Interfaces: [][]string{block}})
			if len(names) != 1 || seen[names[0]] || !exactKeeneticHasInterface(running, names[0]) {
				continue
			}
			seen[names[0]] = true
			blocks = append(blocks, block)
		}
	}
	if len(blocks) == 0 {
		return nil
	}
	return &keenetic.Plan{Interfaces: blocks}
}
