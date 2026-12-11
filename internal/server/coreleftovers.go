package server

import (
	"context"
	"log"
	"path/filepath"
	"time"

	"wayhop/internal/core"
	"wayhop/internal/pbr"
)

// coreLeftoverCleanup and coreLeftoverRecording are seams: the package's tests replace the first with
// a fake and turn the second off, so no test runs ip or nft against the host it runs on.
var (
	coreLeftoverCleanup = func(ctx context.Context, sb *core.SingBox, protected map[int]bool) (core.LeftoverReport, error) {
		return sb.CleanupLeftovers(ctx, protected)
	}
	coreLeftoverRecording = true
)

// coreLeftoverStateFile is the file, in the data directory, that core records the ip rules a started
// sing-box installed in (core/leftovers.go).
const coreLeftoverStateFile = "singbox-kernel-rules.json"

// coreLeftoverPath is where the core's start record lives: the data directory, else the core
// config's directory.
func (s *Server) coreLeftoverPath() string {
	cfg := s.config()
	dir := cfg.DataDir
	if dir == "" {
		if cfg.SingBox.Config == "" {
			return ""
		}
		dir = filepath.Dir(cfg.SingBox.Config)
	}
	return statePath(filepath.Join(dir, coreLeftoverStateFile))
}

// noteCoreLeftoverRecord points the core at its start record. It runs before boot converge starts
// the core. The demo records nothing.
func (s *Server) noteCoreLeftoverRecord() {
	if s.singbox == nil || s.config().Demo || !coreLeftoverRecording {
		return
	}
	s.singbox.SetLeftoverStateFile(s.coreLeftoverPath())
}

// wayhopRouteTables are the routing tables WayHop's own kernel plane uses or may use: the whole
// allocation window, and every table of the plans on record (installed, live Test state, the one a
// previous process left). A leftover cleanup never removes a rule that looks one of them up.
func (s *Server) wayhopRouteTables() map[int]bool {
	tables := make(map[int]bool)
	opt := exactKernelOptions()
	base := opt.TableBase
	if base == 0 {
		base = 151 // pbr's default, as withDefaults applies it
	}
	for t := base; t <= pbr.HandoffReturnTable(opt); t++ {
		tables[t] = true
	}
	plans := []*pbr.Plan{s.installedKernelPlan(), s.bootDroppedPlan}
	if live := s.liveRevision(); live != nil {
		plans = append(plans, live.Materialization.kernelPlan())
	}
	for _, p := range plans {
		if p == nil {
			continue
		}
		for _, e := range p.Egresses {
			if e.Table > 0 {
				tables[e.Table] = true
			}
		}
	}
	return tables
}

// cleanupCoreLeftovers removes the kernel state a sing-box that did not exit cleanly left behind:
// its auto_redirect nft table (which, with no process behind it, sends every TCP connection to a dead
// port and DNS to a dead address) and the ip rules it installed. It runs wherever WayHop wants the
// core absent and has just made sure it is: the core adapter's ensure_absent (apply, routing off,
// teardown, boot converge of a core-free plan) and the engine removal paths. The core does nothing
// while any sing-box process is alive. What was removed is logged and alerted once; a failure is
// logged and never fails the caller, whose own job (stopping the core) is done.
func (s *Server) cleanupCoreLeftovers(ctx context.Context, why string) {
	if s.singbox == nil || s.config().Demo {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	rep, err := coreLeftoverCleanup(ctx, s.singbox, s.wayhopRouteTables())
	if err != nil {
		log.Printf("core: removing what a dead sing-box left in the kernel (%s) failed in part: %v", why, err)
	}
	if rep.Empty() {
		return
	}
	log.Printf("core: sing-box left kernel state behind (%s); removed: %s", why, rep)
	s.alert("WayHop: sing-box did not shut down cleanly and left routing state in the kernel (" + why +
		"). Removed: " + rep.String())
}
