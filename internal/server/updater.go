package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
	"wayhop/internal/config"
	"wayhop/internal/model"

	"wayhop/internal/platform"
	"wayhop/internal/pm"
	"wayhop/internal/updater"
	"wayhop/internal/updatetx"
	"wayhop/internal/version"
)

// handleUpdaterEngines lists managed engines with their installed status (no network).
func (s *Server) handleUpdaterEngines(w http.ResponseWriter, r *http.Request) {
	type item struct {
		updater.Engine
		Installed     updater.Installed     `json:"installed"`
		LastError     string                `json:"last_error,omitempty"`
		Package       updater.PackageStatus `json:"package_status"`
		NativeManaged bool                  `json:"native_managed,omitempty"` // owned by opkg/apk at its path -> update via the PM, not the panel
		NativeOwner   string                `json:"native_owner,omitempty"`   // the owning package, for the UI hint ("apk upgrade <pkg>")
		// FeedOnly: this WayHop installs programs only with the package manager (updater.FeedOnly), so
		// the row offers no release of the engine.
		FeedOnly bool `json:"feed_only,omitempty"`
		// Ownership could not be determined (package manager busy or absent). NOT the same as
		// "not owned": the install/remove path refuses in this state, so the UI must not offer
		// controls that will be refused. Sent explicitly rather than omitted, so a client can tell
		// "unknown" from a field that simply was not populated.
		OwnershipUnknown bool `json:"ownership_unknown"`
		// CarriedByKernel says the router carries this engine's protocol natively, so the engine
		// binary is not needed here. Both halves of this were already known and never put side by
		// side: the engine list said "AmneziaWG (userspace) — not installed" while
		// /api/native/capabilities said `"amneziawg": true`, on a router whose kernel module was
		// carrying the operator's tunnel at that moment. The page could only report a gap.
		CarriedByKernel bool `json:"carried_by_kernel,omitempty"`
		// UsedBy names the configured connections and features that need this engine. It is what turns
		// the page from a catalog into an answer: an empty list means removing it breaks nothing and
		// that "not installed" is the normal state here, while a non-empty one names exactly what
		// would stop working. Populated for the core only — the other entries have no equivalent
		// question yet (a plugin is used by the connection that names it, which the row already says).
		UsedBy []string `json:"used_by,omitempty"`
		// StartError is why the installed core does not start on this router: "up to date" was all the
		// page said about a build that cannot run here.
		StartError string `json:"start_error,omitempty"`
		// AWG is the AmneziaWG 3 component's own block (awgcomponent.go): the one engine whose
		// "needed here" depends on the configured connections, not only on the router.
		AWG *awgComponentStatus `json:"awg,omitempty"`
	}
	// One capability probe for the whole list rather than one per engine: it reads /proc, /lib and the
	// package database, and doing that seven times to answer the same question would show up as a
	// slow page.
	caps := platform.DetectCapabilities()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	// Read the profile once, for the same reason: coreDependents walks endpoints and DNS servers, and
	// that answer is identical for every engine in the list.
	prof := s.store.Profile()
	coreUsers := s.coreUsers(prof, caps)
	out := make([]item, 0, len(updater.Engines))
	for _, e := range updater.Engines {
		pkg := s.updater.EnginePackageStatus(ctx, e)
		if e.ID == awgGoEngine {
			// Where the page first learns that a package owns amneziawg-go, the copy WayHop kept
			// compressed goes, before the row reads what is installed.
			s.awgDropStaleStore(pkg)
		}
		// InstalledFor, not Installed: a binary opkg/apk owns is reported at the package's version and
		// with the package as its source - amneziawg-go's own --version is upstream's stale constant.
		it := item{Engine: e, Installed: s.updater.InstalledFor(e, pkg), LastError: s.updErr(e.ID),
			Package: pkg, NativeManaged: pkg.Managed, NativeOwner: pkg.Package, OwnershipUnknown: !pkg.OwnershipKnown,
			CarriedByKernel: e.Provides != "" && caps.Native[e.Provides], FeedOnly: s.feedOnly()}
		if e.Role == "core" {
			it.UsedBy = coreUsers
			if it.Installed.Present && s.coreVersion(s.config()) == "" {
				it.StartError = s.coreStartError()
			}
		}
		if e.Role == "socks-plugin" {
			it.UsedBy = engineUsers(prof, model.Engine(e.ID))
		}
		if e.ID == tgBridgeEngineID && s.config().TelegramBridge.Enabled {
			it.UsedBy = []string{"Telegram bridge"}
		}
		if e.Provides == "amneziawg" {
			st := s.awgComponent(ctx, prof)
			it.AWG = &st
			it.CarriedByKernel = awgCarriedByKernel(it.CarriedByKernel, st)
		}
		out = append(out, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"arch":            s.updater.Arch,
		"mirrors":         s.updater.Mirrors,
		"package_manager": string(s.updater.PMKind()),
		"engines":         out,
	})
}

// handleUpdaterVersions returns the latest + recent release tags via mirrors.
func (s *Server) handleUpdaterVersions(w http.ResponseWriter, r *http.Request) {
	e := updater.EngineByID(r.PathValue("id"))
	if e == nil {
		writeErr(w, http.StatusNotFound, "unknown engine")
		return
	}
	if s.feedOnly() {
		writeErr(w, http.StatusConflict, updater.ErrFeedOnly.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	if e.SourceOnly {
		resp := map[string]any{"source_only": true, "note": e.Note, "installed": s.updater.Installed(*e).Version}
		if tags, err := s.updater.Tags(ctx, *e, 15); err != nil {
			resp["error"] = err.Error()
		} else {
			resp["versions"] = tags
			if len(tags) > 0 {
				resp["latest"] = tags[0]
			}
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	// Versions come from the line the installed build belongs to: the sing-box-extended fork lists
	// the fork's releases, never upstream's as its "updates" (public issue #1). The other line is
	// listed apart, as a switch the install path makes the operator confirm.
	inst := s.updater.Installed(*e)
	line := updater.LineEngine(*e, inst.Variant)
	rels, err := s.updater.List(ctx, line, 15)
	if err != nil {
		writeErr(w, http.StatusBadGateway, s.releaseSourceUnreachable("could not reach the release source (try a mirror in config): ", err))
		return
	}
	if line.Repo != e.Repo {
		resp := map[string]any{"latest": updater.LatestStable(rels), "versions": releaseTags(rels),
			"installed": inst.RawVersion, "installed_label": inst.Label, "variant": inst.Variant, "variant_repo": line.Repo}
		if up, uerr := s.updater.List(ctx, *e, 15); uerr == nil {
			resp["switch_versions"], resp["switch_label"] = releaseTags(up), updater.VariantName("")
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	tags := releaseTags(rels)
	// "latest" must be the newest STABLE release: GitHub returns newest-first, but the top entry can
	// be a prerelease (e.g. a sing-box 1.14.0-alpha that outranks the 1.12.x line the panel targets),
	// which must never be surfaced as the recommended version. LatestStable skips prereleases.
	latest := updater.LatestStable(rels)
	resp := map[string]any{
		"latest":    latest,
		"versions":  tags,
		"installed": inst.Version,
	}
	if inst.Label != "" {
		resp["installed_label"] = inst.Label
	}
	writeJSON(w, http.StatusOK, resp)
}

func releaseTags(rels []updater.Release) []string {
	tags := make([]string, 0, len(rels))
	for _, rl := range rels {
		tags = append(tags, rl.Tag)
	}
	return tags
}

// handleUpdaterFit answers what an install would cost and whether it fits — before it runs.
//
// Read-only. The disk pre-flight lives inside Install, so without this a small-flash router's
// operator would pick a version, press Install and only then learn the binary could never fit. Same predicate, same directory,
// same numbers — reported while the choice is still open.
func (s *Server) handleUpdaterFit(w http.ResponseWriter, r *http.Request) {
	// "self" is measured against the RUNNING binary's own directory and with the mandatory rollback
	// backup counted — SelfUpdate's numbers, not an engine's. Without this the panel could not ask
	// the question at all for WayHop's own row: EngineByID has no wayhop entry, so /fit would answer
	// 404. On a small-flash router this matters (for example 13 MiB free against ~27 MiB needed).
	if r.PathValue("id") == "self" {
		s.handleSelfFit(w, r)
		return
	}
	// The AmneziaWG feed install answers the same question - what would an install do here, before it
	// runs - with the installer's own dry run (awgcomponent_install.go).
	if r.PathValue("id") == awgFeedID {
		s.handleAWGPlan(w, r)
		return
	}
	e := updater.EngineByID(r.PathValue("id"))
	if e == nil {
		writeErr(w, http.StatusNotFound, "unknown engine")
		return
	}
	tag := r.URL.Query().Get("version")
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if tag == "" {
		rels, err := s.updater.List(ctx, updater.LineEngine(*e, s.updater.Installed(*e).Variant), 15)
		if err != nil {
			writeErr(w, http.StatusBadGateway, s.releaseSourceUnreachable("could not reach the release source: ", err))
			return
		}
		// The same choice the page's primary button makes: newest STABLE, never a prerelease.
		tag = updater.LatestStable(rels)
		if tag == "" {
			writeErr(w, http.StatusBadGateway, "no stable release to measure")
			return
		}
	}
	fit, err := s.updater.Fit(ctx, *e, tag)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, fit)
}

// downloadPathSuffix names the outbound a fetch was bound to, for the message that reports it failing.
//
// A download bound to a tunnel is the first thing to suspect when the release source cannot be
// reached, and the operator has no way to remember it from the error: a check bound to a group can
// fail on every source while the same request over the ordinary path succeeds. Empty when downloads take the ordinary
// path, because then there is no extra suspect to name.
// releaseSourceUnreachable is the whole message for "the release list could not be fetched".
//
// One definition for both call sites, so neither handler can forget the bound-path note: callers get
// the complete sentence or nothing.
func (s *Server) releaseSourceUnreachable(lead string, err error) string {
	msg := lead + err.Error()
	// Naming the bound download path is only worth doing when the path is a suspect. If the release
	// host ITSELF answered, the path carried a full TLS request there and the answer back, so it is
	// the one element that demonstrably works — and the message would send the operator to change a
	// setting that cannot help (for example a direct HTTP 404 from a repository with no public
	// releases).
	if st := directAnswered(err); st != 0 {
		return msg + fmt.Sprintf(" — the release host itself answered (HTTP %d), so the download path"+
			" carried the request; the failure is at the source, not on the way to it", st)
	}
	return msg + s.downloadPathSuffix()
}

// directAnswered reports the HTTP error status the DIRECT source answered with, or 0 when no such
// answer arrived. Two restrictions:
//
// Only the DIRECT attempt counts, for the reason selfChannelMissing gives at length: a mirror is a
// third party, so its status describes the mirror and not the release host.
//
// Only a status that is itself the refusal counts. A 200 that still ended in failure is the shape of
// a transfer dying part-way, and a tunnel dropping mid-body is exactly when the bound path IS the
// suspect. Accepting any status would clear the path on the strength of an answer that never
// finished arriving.
//
// The test is on the STATUS, not on the category: categorize() ends in `return CatHTTP` as its
// default, so a body that would not decode at 200 is filed under CatHTTP too. The condition here is
// deliberately the same one the fetcher uses to file a real refusal (updater.go: status != 0 &&
// status != 200), so the two cannot drift into disagreeing about what "the server refused" means.
func directAnswered(err error) int {
	var fe *updater.FetchError
	if !errors.As(err, &fe) {
		return 0
	}
	for _, a := range fe.Attempts {
		if a.Source == "direct" && a.Status != 0 && a.Status != http.StatusOK {
			return a.Status
		}
	}
	return 0
}

func (s *Server) downloadPathSuffix() string {
	if s == nil || s.updater == nil {
		return ""
	}
	iface := s.updater.BoundInterface()
	if iface == "" {
		return ""
	}
	return fmt.Sprintf(" — downloads are bound to %q (%s); if that path is down, change “Download components through” to the router's ordinary path", s.config().Updater.DownloadVia, iface)
}

// handleUpdaterInstall downloads + installs a chosen version (the side-effecting action).
func (s *Server) handleUpdaterInstall(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") == awgFeedID {
		s.handleAWGInstall(w, r)
		return
	}
	e := updater.EngineByID(r.PathValue("id"))
	if e == nil {
		writeErr(w, http.StatusNotFound, "unknown engine")
		return
	}
	var body struct {
		Version string `json:"version"`
		// ReplaceVariant is the operator's yes to replacing the installed sing-box line with the other
		// (upstream over the sing-box-extended fork, or back): asked, never assumed.
		ReplaceVariant bool `json:"replace_variant"`
	}
	_ = decodeJSONBody(r.Body, &body)
	if body.Version == "" {
		writeErr(w, http.StatusBadRequest, "version required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 180*time.Second)
	defer cancel()
	// One engine install at a time, from the download to the commit or the rollback below: the
	// binary an install replaces is kept under one name, and a second install running through the
	// middle of the first would drop that copy or leave its own in its place.
	s.engineInstallMu.Lock()
	defer s.engineInstallMu.Unlock()
	tag, err := s.updater.InstallWith(ctx, *e, body.Version, updater.InstallOptions{ReplaceVariant: body.ReplaceVariant})
	if err != nil {
		// A line switch is a question, answered like needs_stop: nothing was downloaded, no last_error.
		var vs *updater.VariantSwitchError
		if errors.As(err, &vs) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "variant_switch": true})
			return
		}
		// A native-PM policy refusal is a 409 (permanent state: "use opkg/apk"), NOT an install
		// failure — don't persist it as last_error, which nothing could ever clear for a PM-owned
		// engine (both clearing paths, a successful install or uninstall, are refused forever).
		var nm *updater.NativeManagedError
		if errors.As(err, &nm) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		// An engine with no prebuilt releases is the same shape of answer: a permanent property of
		// the engine, known before anything was attempted, not a download that failed. It was
		// answering 502 — "the upstream is broken" — for a request that never reached an upstream,
		// and persisting it as last_error meant the row carried an install FAILURE for a build that
		// was never going to be downloaded. Neither is true of "this one is built from source".
		if e.SourceOnly {
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.setUpdErr(e.ID, err.Error())
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	s.setUpdErr(e.ID, "") // a successful install clears any prior failure reason
	s.forgetCapabilities()
	// If this updated the running primary core, reload it — UNDER applyMu so it can't
	// interleave with handleApply's / the fail-safe's Stop+Start+Reload. Reload drops the
	// core's lock between Stop and Start, so two concurrent reloads could each spawn a
	// sing-box while the other's old process is still draining — two instances both
	// installing TUN auto_route / auto_redirect kernel rules. applyMu is the same gate the
	// apply path holds end-to-end, making the two mutually exclusive. Re-check Running()
	// under the lock so it doesn't resurrect a core an in-flight apply intentionally stopped.
	reloaded := false
	reloadErr := ""
	if e.ID == "sing-box" && s.singbox != nil {
		s.applyMu.Lock()
		if s.singbox.Running() {
			if err := s.singbox.Reload(); err == nil {
				reloaded = true
			} else {
				reloadErr = err.Error()
				// The core was carrying traffic and does not start on the new binary (a release that
				// refuses the present config, say). The binary it ran on is put back and started
				// again: reported as an install that happened, this left routing down on a core
				// that could not start, with the working binary gone.
				if rolled, rerr := s.updater.EngineRollback(*e); rerr != nil {
					log.Printf("updater: %s %s did not start (%s) and the previous binary could not be put back: %v", e.ID, tag, reloadErr, rerr)
				} else if rolled {
					back := "and is running again"
					if err := s.singbox.Reload(); err != nil {
						back = "but it did not start either: " + err.Error()
					}
					s.applyMu.Unlock()
					msg := fmt.Sprintf("%s %s was downloaded but the core did not start with it (%s). The previous binary was put back %s.", e.ID, tag, reloadErr, back)
					log.Printf("updater: %s", msg)
					s.setUpdErr(e.ID, msg)
					s.forgetCapabilities()
					writeErr(w, http.StatusBadGateway, msg)
					return
				}
			}
		}
		s.applyMu.Unlock()
	}
	// The core was ABSENT and the applied plan expects one: start it the same way a restart does.
	//
	// Without this, reinstalling a removed sing-box is a dead end: the binary is back but the core
	// stays down, and nothing is pending (installing a binary changes neither profile nor config), so
	// there is no Apply to run. Converging to the committed materialization, as a daemon restart does,
	// is the step to take, and it needs no operator at all.
	//
	// converge takes applyMu itself, so it runs outside the reload block above.
	//
	// The binary the install replaced is still kept here, and goes only once this first start on the
	// new one has worked (EngineCommit below). A stopped core is what the space refusal asks for on a
	// tight flash, so this is the usual way in there, and dropping the copy first left a release that
	// does not start with nothing to go back to.
	converged := false
	if e.ID == "sing-box" && s.singbox != nil && !reloaded && !s.singbox.Running() {
		// Each start runs on its own clock, not the request's: the download may have used most of the
		// request's budget, and a closed browser tab is not a reason to leave the core down.
		converge := func() (bool, error) {
			startCtx, cancelStart := context.WithTimeout(context.WithoutCancel(r.Context()), engineStartBudget)
			defer cancelStart()
			return s.convergeAfterInstall(startCtx)
		}
		fs := engineFirstStart(converge,
			func() (bool, error) { return s.updater.EngineRollback(*e) },
			func(err error) bool { return coreStepFailed(err) && !s.singbox.Running() })
		switch {
		case fs.rolled:
			msg := fmt.Sprintf("%s %s was downloaded but the core did not start with it (%v). The previous binary was put back %s.", e.ID, tag, fs.err, fs.back)
			log.Printf("updater: %s", msg)
			s.setUpdErr(e.ID, msg)
			s.forgetCapabilities()
			writeErr(w, http.StatusBadGateway, msg)
			return
		case fs.err != nil:
			if fs.rollbackErr != nil {
				log.Printf("updater: %s %s did not start and the previous binary could not be put back: %v", e.ID, tag, fs.rollbackErr)
			}
			s.updater.EngineCommit(*e)
			log.Printf("updater: %s installed %s but converging to the applied configuration failed: %v", e.ID, tag, fs.err)
			resp := map[string]any{"installed": tag, "engine": e.ID, "reloaded": false, "converge_error": fs.err.Error()}
			writeJSON(w, http.StatusOK, resp)
			return
		case fs.converged:
			converged = true
			log.Printf("updater: %s installed %s; converged to the applied configuration", e.ID, tag)
		}
	}
	// Nothing below puts the old binary back: the core runs on the new one, nothing applied runs a
	// core, or this is an engine whose start nobody watches here.
	s.updater.EngineCommit(*e)
	resp := map[string]any{"installed": tag, "engine": e.ID, "reloaded": reloaded, "converged": converged}
	// A plugin connection that was waiting for this binary (ByeDPI, nfqws2) starts now. Supervise only
	// relaunches procs that died, and nothing is pending after an install (a binary is neither profile
	// nor config), so without this it waited for a daemon restart while Health kept saying "install
	// it". A running one is restarted onto the new file, as the package-manager path does.
	if e.ID != "sing-box" {
		if n := s.restartEngineUsers(*e); n > 0 {
			resp["restarted"] = n
		}
	}
	s.compNoteManual(e.ID, tag)
	if on := s.switchOnHeld(r.Context(), true); len(on) > 0 {
		resp["switched_on"] = on
	}
	if reloadErr != "" {
		// The install succeeded but the core didn't come back on this reload — surface it instead of
		// reporting a bare success, and log it. Reload re-asserts desired=true, so the watchdog retries.
		log.Printf("updater: %s installed %s but sing-box reload failed: %s", e.ID, tag, reloadErr)
		resp["reload_error"] = reloadErr
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleUpdaterUninstall deletes an installed engine binary from BinDir. A RUNNING engine's binary
// can't be cleanly removed — the deleted inode keeps running as an unmanageable orphan (holding
// ports/locks) — so the process is stopped FIRST. For the core (sing-box) that stops the VPN datapath,
// so it needs an explicit stop:true; core.Stop() also clears Desired() so the watchdog leaves it
// down instead of respawning onto a now-missing binary. Plugin engines are stopped via
// plugins.StopByBin with no stop:true gate (removing a plugin implies stopping it; the gate is
// core-only by design). ORDER MATTERS: every reason Uninstall could refuse (PM-owned binary,
// source-only, nothing panel-installed) is prechecked BEFORE any process is stopped — otherwise a
// refusal would leave the core down (watchdog disarmed) with nothing removed: routing dead on a
// router whose sing-box belongs to opkg/apk.
func (s *Server) handleUpdaterUninstall(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") == awgFeedID {
		s.handleAWGUninstall(w, r)
		return
	}
	e := updater.EngineByID(r.PathValue("id"))
	if e == nil {
		writeErr(w, http.StatusNotFound, "unknown engine")
		return
	}
	if err := s.updater.UninstallPrecheck(*e); err != nil {
		var nm *updater.NativeManagedError
		if errors.As(err, &nm) {
			writeErr(w, http.StatusConflict, err.Error()) // policy conflict: defer to opkg/apk
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var body struct {
		Stop bool `json:"stop"`
	}
	_ = decodeJSONBody(r.Body, &body)
	// Hold applyMu across the WHOLE stop→delete, not just the stop. handleApply takes the same lock
	// end-to-end; releasing it right after Stop() would leave a window in which a concurrent Apply
	// could take the lock and restart the core onto the very binary about to be unlinked, and this
	// path would then delete the file and report removed:true while the old inode kept running as an
	// unmanageable orphan (the sibling of the PM-remove race). Uninstall takes no lock of
	// its own, so this cannot deadlock. The read-only precheck above stays outside the lock.
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	stopped := false
	if e.ID == "sing-box" && s.singbox != nil && s.singbox.Running() {
		if !body.Stop {
			// The same refusal the package path answers with, in the same shape: needs_stop makes it a
			// QUESTION the panel can ask and the operator can answer, rather than an instruction to
			// "resend with stop:true".
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": "sing-box is running, and removing it deletes the binary the router is using " +
					"right now. That stops the VPN datapath until sing-box is installed again.",
				"needs_stop": true,
			})
			return
		}
		if err := s.singbox.Stop(); err != nil { // clears Desired() → watchdog won't respawn it
			writeErr(w, http.StatusInternalServerError, "could not stop sing-box before removal: "+err.Error())
			return
		}
		stopped = true
	}
	if e.ID != "sing-box" && s.plugins != nil {
		// Plugin engines (amneziawg-go, nfqws2): stop the running plugin proc before removal so the removed
		// binary can't leave an orphan (no stop:true gate — removing a plugin implies stopping it;
		// the gate is only for the routing core). No-op if it isn't a running plugin.
		if n := s.plugins.StopByBin(e.BinName); n > 0 {
			stopped = true
		}
	}
	if err := s.updater.Uninstall(*e); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if e.ID == tgBridgeEngineID {
		s.syncTelegramBridge() // stopped above; it now reads as waiting for its binary
	}
	s.setUpdErr(e.ID, "") // a removed engine carries no stale failure reason
	if e.ID == "sing-box" {
		// The binary is gone and nothing will start the core again to undo its kernel state.
		s.cleanupCoreLeftovers(r.Context(), "sing-box was removed")
		// The core guard moves the committed configuration off it now rather than at its next tick. It
		// takes applyMu, held here until this handler returns.
		s.forgetCapabilities()
		s.kickCoreGuard()
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": e.ID, "stopped": stopped})
}

// setUpdErr records (msg != "") or clears (msg == "") an engine's last install-failure reason
// so the Updater UI can show WHY it failed even after the toast fades or the page reloads.
func (s *Server) setUpdErr(id, msg string) {
	s.updErrMu.Lock()
	defer s.updErrMu.Unlock()
	if s.updErrs == nil {
		s.updErrs = map[string]string{}
	}
	if msg == "" {
		delete(s.updErrs, id)
	} else {
		s.updErrs[id] = msg
	}
}

// updErr returns an engine's last recorded install-failure reason ("" if none).
func (s *Server) updErr(id string) string {
	s.updErrMu.Lock()
	defer s.updErrMu.Unlock()
	return s.updErrs[id]
}

// --- WayHop self-update ---------------------------------------------------

// selfChannelMissing reads "the release list is not published" out of the attempt list.
//
// Only the DIRECT attempt can establish it, and only with a 404. That is the request that reached
// GitHub itself, and 404 is the one answer meaning the release list is not there for us — the same
// answer whether the repository is private or simply has no releases. Either
// way there is nothing to update to, which is a property of the build rather than a fault to fix.
//
// Mirrors are deliberately ignored, in both directions: a mirror's refusal is about the mirror, and a
// mirror's 404 can equally mean it does not carry the path. Requiring every source to agree would
// therefore almost never fire, and trusting a mirror alone would let a proxy outage
// masquerade as "this build does not self-update".
//
// 403 is excluded even from the direct source: GitHub answers 403 for rate limiting, and calling a
// throttle "no update channel" would bury a check that succeeds again within the hour.
func selfChannelMissing(attempts []updater.Attempt) bool {
	for _, a := range attempts {
		if a.Source == "direct" && a.Status == http.StatusNotFound {
			return true
		}
	}
	return false
}

// handleSelfStatus reports WayHop's own version and whether a newer release exists.
func (s *Server) handleSelfStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.selfStatus(r.Context()))
}

// selfStatus is the self-update check behind the Components page and the Telegram bot.
func (s *Server) selfStatus(parent context.Context) map[string]any {
	c := s.config()
	repo := c.Updater.SelfRepo
	if repo == "" {
		repo = updater.DefaultSelfRepo
	}
	out := map[string]any{
		"current":     version.Version,
		"repo":        repo,
		"arch":        s.updater.Arch,
		"auto_update": c.Updater.ComponentAuto(compSelfID),
	}
	out["package_manager"] = string(s.updater.PMKind())
	if s.feedOnly() {
		out["feed_only"] = true
		out["upgrade_command"] = selfFeedCommand(s.updater.PMKind())
	}
	s.selfUpdateReport(out)
	if out["update_pending"] == true {
		return out // the package manager may be at work itself, and what it says now is not the answer
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	if exe, exeErr := os.Executable(); exeErr == nil {
		pkg := s.updater.SelfPackageStatus(ctx, exe)
		out["package_status"] = pkg
		out["native_managed"] = pkg.Managed
		out["ownership_unknown"] = !pkg.OwnershipKnown
		// A package-owned executable must use the package catalog as its only update authority. Asking
		// GitHub here produced a network error the UI called an update failure, then the same row said
		// the panel would refuse the update regardless. Return the complete apk/opkg state instead.
		if pkg.Managed || !pkg.OwnershipKnown {
			out["latest"] = pkg.LatestVersion
			out["update_available"] = pkg.State == updater.PackageStateBehind
			out["version_comparable"] = pkg.State == updater.PackageStateBehind ||
				pkg.State == updater.PackageStateCurrent || pkg.State == updater.PackageStateAhead
			out["runs_another"] = runsAnotherBuild(pkg.InstalledVersion, version.Version)
			return out
		}
	}
	if s.feedOnly() {
		out["no_channel"], out["no_channel_words"] = true, updatetx.Words{{Tpl: noChannelFeed}}
		return out
	}
	rel, err := s.updater.SelfLatest(ctx, repo)
	if err != nil {
		out["error"] = err.Error()
		// The message is safe on its own — a *FetchError never carries a URL — but a chip cannot
		// render a sentence and a truncated one in a `title` is unreachable on touch. So the short
		// label and the per-source detail are separate fields: the chip shows the label, the details
		// panel shows each attempt with its redacted host, duration and category.
		var fe *updater.FetchError
		if errors.As(err, &fe) {
			out["error_summary"] = fe.Summary()
			out["attempts"] = fe.Attempts
			if hint := s.refusedHint(fe.Attempts); len(hint) > 0 {
				out["error_hint"], out["error_hint_words"] = hint.In(func(sentence string) string { return sentence }), hint
			}
			// A release endpoint that answers 404 is not a broken check — it is a build with nowhere to
			// update FROM, which is what a private repository (this one, for now) and a repository with
			// no releases both look like to an unauthenticated client. Reported apart from `error` so
			// the panel can say "this build does not self-update" instead of "the update check failed",
			// which sends an operator hunting a network fault that does not exist.
			if selfChannelMissing(fe.Attempts) {
				out["no_channel"] = true
				out["no_channel_words"] = updatetx.Words{{Tpl: noChannelMissing, Args: []string{repo}}}
			}
		}
	} else {
		out["latest"] = rel.Tag
		// Whether the comparison could be MADE is reported separately from its outcome, so an
		// unparseable tag is not rendered as a confident "up to date".
		newer, decided := updater.Compare(version.Version, rel.Tag)
		out["version_comparable"] = decided
		if decided {
			out["update_available"] = newer
		}
	}
	return out
}

// handleSelfUpdate downloads + swaps the WayHop binary for the latest (or a given)
// release, then restarts the service so the new binary takes over. The swap is guarded
// by a sanity-run of the new binary (see updater.SelfUpdate); the old binary is kept at
// <exe>.bak for manual rollback.
func (s *Server) handleSelfUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Version string `json:"version"`
	}
	_ = decodeJSONBody(r.Body, &body)
	// The update is the router's own work from here. It went with the request, so a phone that locked its
	// screen or lost the Wi-Fi during the download ended it, and the page came back with no word of it.
	code, out := s.selfInstall(context.WithoutCancel(r.Context()), body.Version)
	if tag, _ := out["version"].(string); tag != "" && r.Context().Err() != nil {
		s.selfUpdateUnheard(tag, fmt.Sprint(out["error"]))
	}
	writeJSON(w, code, out)
}

// notAnUpdate says why installing release tag over the running version would not be an update, or ""
// when it would be one or the two cannot be compared (a tag with no version in it is left to the
// install, as before).
func notAnUpdate(running, tag string) string {
	if newer, decided := updater.Compare(running, tag); decided && !newer {
		return fmt.Sprintf("the newest release is %s and this is %s: nothing to update", tag, running)
	}
	return ""
}

// feedOnly reports a build from a distribution's own feed (version.Channel): see updater.FeedOnly.
func (s *Server) feedOnly() bool { return s.updater != nil && s.updater.FeedOnly }

var reRelease = regexp.MustCompile(`^\d+\.\d+\.\d+`)

// runsAnotherBuild reports a program of another release than its package: after an update that was undone
// the package manager's record goes on naming the version that did not stay. Versions without the usual
// three numbers say nothing.
func runsAnotherBuild(installed, running string) bool {
	pkg, run := reRelease.FindString(installed), reRelease.FindString(running)
	return pkg != "" && run != "" && pkg != run
}

// selfFeedCommand is what the operator runs to update a WayHop from the distribution's own feed. The
// panel does not run it: the package's scripts restart the daemon that would be waiting for it.
func selfFeedCommand(kind pm.Kind) string {
	if kind == pm.Opkg {
		return "opkg update && opkg upgrade wayhop"
	}
	return "apk update && apk upgrade wayhop"
}

// selfInstall is the self-update itself, for the Components page and the Telegram bot. An error
// comes back as {"error": ...} with its status, like writeErr writes it.
func (s *Server) selfInstall(parent context.Context, tag string) (int, map[string]any) {
	fail := func(code int, msg string) (int, map[string]any) { return code, map[string]any{"error": msg} }
	if s.feedOnly() {
		return fail(http.StatusConflict, "this WayHop comes from the router's package feed; update it with "+selfFeedCommand(s.updater.PMKind()))
	}
	c := s.config()
	repo := c.Updater.SelfRepo
	if repo == "" {
		repo = updater.DefaultSelfRepo
	}
	ctx, cancel := context.WithTimeout(parent, 180*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		return fail(http.StatusInternalServerError, "cannot locate the running binary: "+err.Error())
	}
	// A package-owned WayHop is updated by its package manager (selfupdate_tx.go), which the panel
	// now drives itself rather than sending the operator to SSH. GitHub is not asked: it has no say here,
	// and where it does not answer it held back an update the feed had.
	if st := s.updater.SelfPackageStatus(ctx, exe); st.Managed || !st.OwnershipKnown {
		if st.State == updater.PackageStateNoLists {
			if _, err := s.freshenLists(ctx); err != nil {
				return fail(http.StatusBadGateway, err.Error())
			}
			st = s.updater.SelfPackageStatus(ctx, exe)
		}
		return s.selfInstallPM(ctx, exe, st)
	}
	latestChosen := tag == ""
	if latestChosen {
		rel, err := s.updater.SelfLatest(ctx, repo)
		if err != nil {
			return fail(http.StatusBadGateway, err.Error())
		}
		tag = rel.Tag
	}
	// "Update" with no version named means the newest release, and is an update only if that release
	// is newer than what runs. The release list may come through a mirror when GitHub is slow, and a
	// build ahead of the newest stable release (a release candidate) has nothing newer to take: both
	// ended in an older release being installed, checksum and all. A named version is the operator's
	// own choice and is installed as asked.
	if latestChosen {
		if why := notAnUpdate(version.Version, tag); why != "" {
			return fail(http.StatusConflict, why)
		}
	}
	// The binary swap and a router Apply must never overlap. The currently running process remains
	// valid if restart fails, but no Apply may begin under one executable identity and finish after
	// its on-disk replacement has changed the next-boot recovery program (selfSwapAndJudge holds it).
	installed, restarting, note, err := s.selfSwapAndJudge(ctx, repo, tag, exe, "panel")
	if err != nil {
		var nm *updater.NativeManagedError
		if errors.As(err, &nm) || errors.Is(err, errUpdateInFlight) {
			return fail(http.StatusConflict, err.Error()) // policy: PM-owned (upgrade via opkg/apk), or one update at a time
		}
		return http.StatusBadGateway, map[string]any{"error": err.Error(), "version": tag}
	}
	out := map[string]any{"installed": installed, "restarting": restarting}
	if note != "" {
		out["note"] = note
	}
	return http.StatusOK, out
}

// selfAutoRefusal says why WayHop may not update itself here (a package owns it, or ownership could
// not be checked), as a status and a message; 0 when it may.
func (s *Server) selfAutoRefusal(parent context.Context) (int, string) {
	if s.feedOnly() {
		return http.StatusConflict, "WayHop comes from the router's package feed and is updated with it"
	}
	exe, err := os.Executable()
	if err != nil {
		return 0, ""
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	pkg := s.updater.SelfPackageStatus(ctx, exe)
	cancel()
	if pkg.Managed {
		return http.StatusConflict, "WayHop is managed by " + string(pkg.Manager) + "; automatic updates must use that package channel"
	}
	if !pkg.OwnershipKnown {
		return http.StatusServiceUnavailable, "could not verify WayHop package ownership; retry when the package manager is idle"
	}
	return 0, ""
}

// handleSelfAuto toggles background auto-update of WayHop itself.
func (s *Server) handleSelfAuto(w http.ResponseWriter, r *http.Request) {
	var body enabledBody
	if err := decodeJSONBody(r.Body, &body); err != nil || body.Enabled == nil {
		writeErr(w, http.StatusBadRequest, enabledBodyWanted)
		return
	}
	enabled := *body.Enabled
	if enabled {
		if code, msg := s.selfAutoRefusal(r.Context()); code != 0 {
			writeErr(w, code, msg)
			return
		}
	}
	s.cfgMu.Lock()
	prev := s.cfg.Updater
	s.cfg.Updater.AutoUpdate = enabled
	// The component setting is what the updater reads (compupdate.go); a fresh map, so a config
	// snapshot taken before this write keeps the old one.
	comps := make(map[string]config.ComponentUpdate, len(prev.Components)+1)
	for k, v := range prev.Components {
		comps[k] = v
	}
	cu := comps[compSelfID]
	cu.Auto = &enabled
	comps[compSelfID] = cu
	s.cfg.Updater.Components = comps
	err := s.cfg.Save()
	if err != nil {
		s.cfg.Updater = prev // roll back in-memory on a failed Save: keep memory == disk
	}
	s.cfgMu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "save failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"auto_update": enabled})
}

// autoInstall is one unattended install of tag, the newer release the loop found; it reports whether
// the daemon is being restarted onto it.
//
// A release the supervisor rolled back, or whose update failed, is not installed again unattended: the
// restored daemon starts a fresh timer and still sees it as newer, so every ~17 minutes the routing
// would stop for 90 s and a whole binary would be written to the flash, only to be rolled back again.
// A newer release, or an install from the panel, may try again.
func (s *Server) autoInstall(ctx context.Context, repo, tag string) (restarting bool) {
	restarting, _ = s.autoInstallWhy(ctx, repo, tag)
	return restarting
}

// autoInstallWhy is autoInstall that also says why nothing was restarted onto tag ("" when it was).
func (s *Server) autoInstallWhy(ctx context.Context, repo, tag string) (restarting bool, why string) {
	if etc := s.updateDir(); etc != "" {
		if r, ok := updatetx.ReadResult(etc); ok && sameRelease(r.To, tag) && (r.Result == "rolled_back" || r.Result == "failed") {
			log.Printf("auto-update: not installing %s again: %s", tag, r.Reason)
			return false, compHoldRolled
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return false, "cannot locate the running binary: " + err.Error()
	}
	installed, restarting, note, err := s.selfSwapAndJudge(ctx, repo, tag, exe, "auto-update")
	if err != nil {
		log.Printf("auto-update: %v", err)
		return false, "the install failed: " + err.Error()
	}
	log.Printf("auto-update: installed wayhop %s, restarting=%v %s", installed, restarting, note)
	if !restarting {
		return false, note
	}
	return true, ""
}

// sameRelease reports whether a result's "to" names the release tag. Not every writer records the
// tag: the daemon does ("v0.5.9"), but the installers' marker carries the bare version ("0.5.9",
// which verify.sh copies into its result after a boot inside the window) and their own result the new
// build's --version line ("wayhop 0.5.9 (293a4894bb18, ...)"). Compared as written, a release the
// installer's run rolled back was installed again by the next auto-update tick.
func sameRelease(to, tag string) bool {
	v := releaseVersion(to)
	return v != "" && v == releaseVersion(tag)
}

// releaseVersion is the version a tag, a bare version or a --version line names, without the "v".
// A package revision stays: v0.5.5-r2 is a rebuild that may be the fix for what 0.5.5 broke.
func releaseVersion(s string) string {
	s = strings.TrimSpace(s)
	if ver, _ := updatetx.ParseVersionLine(s); ver != "" {
		s = ver
	}
	return strings.TrimPrefix(s, "v")
}

// handleSelfFit answers GET /api/updater/self/fit — the same shape /fit gives an engine, computed
// the way SelfUpdate computes it. Read-only: it lists a release and stats a directory, nothing more.
func (s *Server) handleSelfFit(w http.ResponseWriter, r *http.Request) {
	c := s.config()
	repo := c.Updater.SelfRepo
	if repo == "" {
		repo = updater.DefaultSelfRepo
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	tag := r.URL.Query().Get("version")
	if tag == "" {
		rel, err := s.updater.SelfLatest(ctx, repo)
		if err != nil {
			// handleSelfStatus reads this exact failure as "this build has no release channel". Two
			// endpoints answering the same 404 with that and with "the release source is unreachable"
			// is a contradiction the operator has no way to settle, so the reading lives in one place.
			var fe *updater.FetchError
			if errors.As(err, &fe) && selfChannelMissing(fe.Attempts) {
				writeErr(w, http.StatusBadGateway, "this build has no release channel: the release list at "+
					repo+" answers 404 — a private repository, or one with no published releases, answers exactly this")
				return
			}
			writeErr(w, http.StatusBadGateway, s.releaseSourceUnreachable("could not reach the release source: ", err))
			return
		}
		tag = rel.Tag
	}
	exe, err := os.Executable()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot locate the running binary: "+err.Error())
		return
	}
	fit, err := s.updater.SelfFit(ctx, repo, tag, exe)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, fit)
}

// engineUsers names the enabled connections a SOCKS-plugin engine runs (a ByeDPI connection needs
// ciadpi), so the Components page can say what a missing binary stops.
func engineUsers(prof model.Profile, engine model.Engine) []string {
	var out []string
	for _, e := range prof.Endpoints {
		if e.Enabled && e.Engine == engine {
			name := e.Name
			if name == "" {
				name = e.ID
			}
			out = append(out, name)
		}
	}
	return out
}

// engineStartBudget bounds one start of the core on a freshly installed binary.
const engineStartBudget = 120 * time.Second

// coreStepFailed reports whether a converge failed in the step that starts the core, and not because
// its time ran out. Only that is evidence against the binary: a failed kernel plane, a refused native
// commit or an expired context say nothing about it.
func coreStepFailed(err error) bool {
	var ae *applyExecError
	return errors.As(err, &ae) && ae.Step == stepCore &&
		!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

// engineFirstStartResult is how the first start on a freshly installed core binary went.
type engineFirstStartResult struct {
	converged   bool   // the applied configuration runs on the new binary
	rolled      bool   // it did not start, and the binary it replaced was put back
	back        string // how that binary fared, in the words the operator reads
	err         error  // why the converge on the new binary failed (nil when it did not)
	rollbackErr error  // the previous binary could not be put back
}

// engineFirstStart starts a core that was not running on its new binary (converge) and, when the
// core itself did not start (binarySuspect), puts the previous binary back (rollback) and starts
// again. A converge that failed elsewhere leaves the new binary in place: the core may well be
// running on it, and putting the old file back under it would only make the answer wrong. converge
// reports false with no error when nothing applied runs a core; rollback reports false when no copy
// was kept (a first install, or one that needed the old binary's space).
func engineFirstStart(converge, rollback func() (bool, error), binarySuspect func(error) bool) engineFirstStartResult {
	ok, err := converge()
	if err == nil {
		return engineFirstStartResult{converged: ok}
	}
	res := engineFirstStartResult{err: err}
	if !binarySuspect(err) {
		return res
	}
	rolled, rerr := rollback()
	if rerr != nil {
		res.rollbackErr = rerr
		return res
	}
	if !rolled {
		return res
	}
	res.rolled, res.back = true, "and the core is running on it again"
	if again, err := converge(); err != nil {
		res.back = "but the core did not start with it either: " + err.Error()
	} else if !again {
		res.back = "and nothing applied runs the core now"
	}
	return res
}

// refusedHint explains a check GitHub refused at once. A refusal inside a fraction of a second is not
// a slow or censored internet, which times out; it is a reject on this side, and on a router running
// WayHop the usual one is WayHop's own: a routing list that sends GitHub to an exit that is not
// running. Seen on OpenWrt after sing-box was removed: the lists it carried kept being handed to it,
// GitHub with them, and the panel said only "cannot connect".
func (s *Server) refusedHint(attempts []updater.Attempt) updatetx.Words {
	if !directRefusedAtOnce(attempts) {
		return nil
	}
	base := updatetx.Phrase{Tpl: hintRefused}
	coreDown := s.singbox == nil || !s.singbox.Running()
	if coreDown && s.store != nil {
		prof := s.store.Profile()
		// The bot sends nothing GitHub-bound, so it is no explanation for a refused download.
		var users []string
		for _, u := range activeCoreDependents(s.coreUsers(prof, platform.DetectCapabilities())) {
			if u != coreUserTelegram {
				users = append(users, u)
			}
		}
		if len(users) > 0 {
			if len(users) == 1 && users[0] == coreUserRouting {
				return updatetx.Words{base, {Tpl: hintRoutingNeedsCore}}
			}
			return updatetx.Words{base, {Tpl: hintNeedsCore, Args: []string{strings.Join(users, ", ")}}}
		}
	}
	return updatetx.Words{base, {Tpl: hintListOrExit}}
}

// What a failed look for a new WayHop is told with: keys of the panel's dictionary (UPDATER_CHECK_TEXTS
// in page-updater.js).
const (
	hintRefused          = "GitHub refused the connection at once, which a slow or blocked internet does not do: something on this router or its network rejected it."
	hintRoutingNeedsCore = "The routing here still needs sing-box, and sing-box is not running, so the traffic handed to it goes nowhere. Install sing-box, or change the routing mode, then Apply."
	hintNeedsCore        = "Still needs sing-box: {0}. It is not running, so the traffic handed to it goes nowhere. Install sing-box, or switch off what needs it, then Apply."
	hintListOrExit       = "A routing list that sends GitHub through a connection that is down does exactly this: check Routing, or set “Download components through” to the router's ordinary path."
	noChannelFeed        = "it was built for the router's package feed, and no installed package owns it"
	noChannelMissing     = "the release list at {0} answers 404, as a private repository or one without published releases does"
)

// directRefusedAtOnce: the direct attempt was refused (not timed out) within half a second.
func directRefusedAtOnce(attempts []updater.Attempt) bool {
	for _, a := range attempts {
		if a.Source == "direct" && a.Category == updater.CatConnect && a.MS < 500 &&
			strings.Contains(a.Detail, "connection refused") {
			return true
		}
	}
	return false
}
