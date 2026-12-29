package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/config"
	"wayhop/internal/localtz"
	"wayhop/internal/platform"
	"wayhop/internal/updater"
	"wayhop/internal/updatetx"
	"wayhop/internal/version"
)

// Component updates (review cycle 4, C4B-U7) and the unapplied-changes reminder (C4B-U6).
//
// Every component the panel installs gets two settings (config.Updater.Components):
//
//   - "Check daily and tell me" (default on): a daily check records "update available X → Y" for the
//     Components row and the Telegram bot.
//   - "Install by itself" (default on for WayHop and the Telegram bridge only, the components whose
//     install does not restart the routing core): inside the window (config.Updater.AutoWindow,
//     04:00-05:00 router time by default) and never while a Safe Test or an Apply runs, the update is
//     installed, checked, and the previous build put back when the check fails.
//
// sing-box is never installed by itself: its install restarts the routing core, so an update is only
// shown, with the row's ordinary Install button. WayHop's own install is judged by the update
// supervisor (internal/updatetx), which already puts the previous build back when the new one does not
// answer; its result is read when the restarted daemon starts.
//
// Flash: the check time lives in RAM. The state file is written only when what it says changes (a new
// release seen, an outcome), so a daily check that finds nothing new writes nothing.

// Outcomes of an automatic install, as the row and the bot show them.
const (
	compAvailable  = "available"
	compInstalled  = "installed"
	compHeld       = "held"
	compRolledBack = "rolled_back"
)

const (
	compSelfID        = "self"
	compStateFile     = "component-updates.json"
	compCheckEvery    = 24 * time.Hour
	compRetryAfter    = time.Hour // a check that failed; twice as long after every further one
	compFirstDelay    = 15 * time.Minute
	compTick          = 5 * time.Minute
	compSettle        = 20 * time.Second
	compPendingRemind = 24 * time.Hour
)

// Reasons an automatic install waits or was undone.
const (
	compHoldTest      = "a Safe Test is running"
	compHoldApply     = "an Apply is running"
	compHoldManaged   = "the package manager owns it; update it there"
	compHoldUnknown   = "could not check who owns the binary"
	compHoldRolled    = "this version was rolled back before; install it by hand to try again"
	compHoldSelfBusy  = "a WayHop update is already in progress"
	compHoldNoInstall = "it is not installed"
)

// compIDs are the components with update settings, in the order the panel lists them.
var compIDs = []string{compSelfID, "sing-box", "amneziawg-go", tgBridgeEngineID}

// compState is what the updater knows about one component. Persisted (compFile) except the fields
// tagged "-".
type compState struct {
	Current   string `json:"current,omitempty"`
	Latest    string `json:"latest,omitempty"`
	Available bool   `json:"available,omitempty"`
	Managed   bool   `json:"managed,omitempty"`
	// Outcome is the last automatic install's: installed | held | rolled_back, with Reason, the
	// version it was about and when.
	Outcome   string `json:"outcome,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Version   string `json:"version,omitempty"`
	OutcomeAt int64  `json:"outcome_at,omitempty"`

	Checked  time.Time `json:"-"`
	CheckErr string    `json:"-"`
	Fails    int       `json:"-"` // checks that failed in a row
}

// checkAgainIn is how long a check's result stands. One that failed is asked again sooner: a router whose
// line was down at that minute heard of no update for a day. Each further failure doubles the wait, so a
// source that never answers here is not asked every hour.
func (st compState) checkAgainIn() time.Duration {
	if st.Fails == 0 {
		return compCheckEvery
	}
	again := compRetryAfter
	for i := 1; i < st.Fails && again < compCheckEvery; i++ {
		again *= 2
	}
	if again > compCheckEvery {
		return compCheckEvery
	}
	return again
}

// compFile is the state file.
type compFile struct {
	Components map[string]compState `json:"components"`
	// SelfPending is the WayHop release an automatic install restarted onto; the next start reads the
	// update supervisor's verdict on it.
	SelfPending string `json:"self_pending,omitempty"`
	// SelfToldAt is the supervisor result (updatetx.Result.At) already told, so a restart does not
	// tell it again.
	SelfToldAt int64 `json:"self_told_at,omitempty"`
	// ListsAt is when a check last fetched the package lists that lie on flash (freshenLists).
	ListsAt int64 `json:"lists_at,omitempty"`
}

// compRunning is what ran before an install: the plugin connections and the Telegram bridge.
type compRunning struct {
	Plugins map[string]bool
	Bridge  bool
}

// compAutoBox is the component updater's state and, for tests, its seams. Every hook is nil in
// production.
type compAutoBox struct {
	mu        sync.Mutex
	loaded    bool
	file      compFile
	lastSaved []byte
	pend      pendingWatch
	// tried is when an install of a component's version last ran (id@version), so one that failed
	// is not downloaded again at every tick of the window: once a day at most.
	tried map[string]time.Time

	now      func() time.Time
	zone     func() *time.Location
	sleep    func(context.Context, time.Duration) error
	check    func(ctx context.Context, id string) (compState, error)
	install  func(ctx context.Context, id, tag string) error
	running  func(id string) compRunning
	restart  func(id string)
	rollback func(id string) (bool, error)
	commit   func(id string)
	self     func(ctx context.Context, tag string) (restarting bool, why string)
	pending  func() (pending bool, applied, saved string, ok bool)
}

func (s *Server) compNow() time.Time {
	if s.compAuto.now != nil {
		return s.compAuto.now()
	}
	return time.Now()
}

func (s *Server) compZone() *time.Location {
	if s.compAuto.zone != nil {
		return s.compAuto.zone()
	}
	return localtz.Location()
}

func (s *Server) compSleep(ctx context.Context, d time.Duration) error {
	if s.compAuto.sleep != nil {
		return s.compAuto.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// compName is how the panel and the bot name a component.
func compName(id string) string {
	if id == compSelfID {
		return "WayHop"
	}
	if e := updater.EngineByID(id); e != nil {
		return e.Name
	}
	return id
}

// --- the window -------------------------------------------------------------------------------------

// parseWindow reads "HH:MM-HH:MM" into minutes of the day. ok is false for anything else, and for an
// empty window (both ends equal).
func parseWindow(w string) (from, to int, ok bool) {
	a, b, found := strings.Cut(strings.TrimSpace(w), "-")
	if !found {
		return 0, 0, false
	}
	hm := func(x string) (int, bool) {
		h, m, found := strings.Cut(strings.TrimSpace(x), ":")
		if !found || len(h) == 0 || len(h) > 2 || len(m) != 2 {
			return 0, false
		}
		hh, err1 := strconv.Atoi(h)
		mm, err2 := strconv.Atoi(m)
		if err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
			return 0, false
		}
		return hh*60 + mm, true
	}
	f, ok1 := hm(a)
	t, ok2 := hm(b)
	if !ok1 || !ok2 || f == t {
		return 0, 0, false
	}
	return f, t, true
}

// autoWindow is the configured window, or the default when it is unset or unreadable.
func autoWindow(u config.Updater) string {
	if _, _, ok := parseWindow(u.AutoWindow); ok {
		return strings.TrimSpace(u.AutoWindow)
	}
	return config.DefaultAutoWindow
}

// inWindow reports whether now, read in loc, falls inside window. A window may wrap past midnight
// (23:00-01:00).
func inWindow(window string, now time.Time, loc *time.Location) bool {
	from, to, ok := parseWindow(window)
	if !ok {
		return false
	}
	if loc != nil {
		now = now.In(loc)
	}
	m := now.Hour()*60 + now.Minute()
	if from < to {
		return m >= from && m < to
	}
	return m >= from || m < to
}

// --- state ------------------------------------------------------------------------------------------

// compStatePath keeps the state beside apply-state.json, on the flash that survives a reboot. DataDir
// is RAM on OpenWrt (/var is /tmp): kept there, a reboot forgot which release had already been told
// (the bot announced an old automatic update again) and which version had been rolled back (it was
// installed again). The file is written only when what it says changes.
func (s *Server) compStatePath() string {
	if dir := s.stateDir(); dir != "" {
		return filepath.Join(dir, compStateFile)
	}
	return s.compLegacyStatePath()
}

// compLegacyStatePath is where earlier builds kept the state, read once when the new place is empty.
func (s *Server) compLegacyStatePath() string {
	dir := s.config().DataDir
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, compStateFile)
}

// compLoad reads the state file once. Caller holds compAuto.mu.
func (s *Server) compLoadLocked() {
	if s.compAuto.loaded {
		return
	}
	s.compAuto.loaded = true
	s.compAuto.file = compFile{Components: map[string]compState{}}
	p := s.compStatePath()
	if p == "" {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		legacy := s.compLegacyStatePath()
		if legacy == "" || legacy == p {
			return
		}
		if b, err = os.ReadFile(legacy); err != nil {
			return
		}
	}
	var f compFile
	if json.Unmarshal(b, &f) != nil {
		return
	}
	if f.Components == nil {
		f.Components = map[string]compState{}
	}
	s.compAuto.file = f
	s.compAuto.lastSaved = b
}

// compSaveLocked writes the state file when what it says changed. Caller holds compAuto.mu.
func (s *Server) compSaveLocked() {
	p := s.compStatePath()
	if p == "" || s.config().Demo {
		return
	}
	b, err := json.Marshal(s.compAuto.file)
	if err != nil || bytes.Equal(b, s.compAuto.lastSaved) {
		return
	}
	if err := atomicfile.Write(p, b, 0o600); err != nil {
		log.Printf("component updates: state not saved: %v", err)
		return
	}
	s.compAuto.lastSaved = b
}

// compGet returns a copy of one component's state.
func (s *Server) compGet(id string) compState {
	s.compAuto.mu.Lock()
	defer s.compAuto.mu.Unlock()
	s.compLoadLocked()
	return s.compAuto.file.Components[id]
}

// compUpdate changes one component's state and saves the file if that changed what it says.
func (s *Server) compUpdate(id string, fn func(*compState)) {
	s.compAuto.mu.Lock()
	defer s.compAuto.mu.Unlock()
	s.compLoadLocked()
	st := s.compAuto.file.Components[id]
	fn(&st)
	s.compAuto.file.Components[id] = st
	s.compSaveLocked()
}

// compVersions is "X → Y" for the row and the bot.
func compVersions(from, to string) string {
	if from == "" {
		from = "?"
	}
	if to == "" {
		to = "?"
	}
	return from + " → " + to
}

// noteCompOutcome records an automatic install's outcome and, when it is news (another outcome,
// reason or version than the last one), logs it and tells the event log (and so the bot).
func (s *Server) noteCompOutcome(id, from, to, outcome, reason string) {
	news := false
	at := s.compNow()
	s.compUpdate(id, func(st *compState) {
		news = st.Outcome != outcome || st.Reason != reason || st.Version != to
		if !news {
			return
		}
		st.Outcome, st.Reason, st.Version, st.OutcomeAt = outcome, reason, to, at.UnixMilli()
		if outcome == compInstalled {
			st.Current, st.Available = to, false
		}
	})
	if !news {
		return
	}
	name := compName(id)
	if reason != "" {
		log.Printf("component update: %s %s %s: %s", name, compVersions(from, to), outcome, reason)
	} else {
		log.Printf("component update: %s %s %s", name, compVersions(from, to), outcome)
	}
	if s.monitor != nil {
		s.monitor.RecordComponentUpdate(id, name, outcome, compVersions(from, to), reason)
	}
}

// --- the check --------------------------------------------------------------------------------------

// compCheck asks whether a newer release of component id exists. No download: a release list, or the
// package catalog for a package-owned binary.
func (s *Server) compCheck(ctx context.Context, id string) (compState, error) {
	if s.compAuto.check != nil {
		return s.compAuto.check(ctx, id)
	}
	if id == compSelfID {
		out, lerr := s.selfStatusFresh(ctx)
		st := compState{Current: version.Version}
		st.Latest, _ = out["latest"].(string)
		st.Available, _ = out["update_available"].(bool)
		st.Managed, _ = out["native_managed"].(bool)
		if e, _ := out["error"].(string); e != "" {
			return st, fmt.Errorf("%s", e)
		}
		if st.Available {
			lerr = nil
		}
		return st, lerr
	}
	e := updater.EngineByID(id)
	if e == nil {
		return compState{}, fmt.Errorf("unknown component %q", id)
	}
	pkg := s.updater.EnginePackageStatus(ctx, *e)
	inst := s.updater.InstalledFor(*e, pkg)
	st := compState{Current: inst.Version, Managed: pkg.Managed}
	if inst.Label != "" && inst.Variant != "" {
		st.Current = inst.Label
	}
	if !inst.Present {
		return st, nil
	}
	if pkg.Managed {
		fetched, lerr := s.freshenLists(ctx)
		if fetched {
			pkg = s.updater.EnginePackageStatus(ctx, *e)
		}
		st.Latest = pkg.LatestVersion
		if st.Available = pkg.State == updater.PackageStateBehind; st.Available {
			lerr = nil
		}
		return st, lerr
	}
	if !pkg.OwnershipKnown {
		return st, fmt.Errorf("%s", compHoldUnknown)
	}
	if s.feedOnly() {
		return st, nil // put there by hand: this build has no release list to compare it with
	}
	rels, err := s.updater.List(ctx, updater.LineEngine(*e, inst.Variant), 15)
	if err != nil {
		return st, err
	}
	st.Latest = updater.LatestStable(rels)
	if st.Latest == "" {
		return st, nil
	}
	var newer, decided bool
	if inst.Variant != "" {
		newer, decided = updater.CompareVariant(inst.RawVersion, st.Latest)
	} else {
		newer, decided = updater.Compare(inst.Version, st.Latest)
		// Newer treats an unreadable installed version as older than anything: not a reason to
		// install by itself.
		if _, curOK := updater.Compare("0", inst.Version); !curOK {
			decided = false
		}
	}
	st.Available = decided && newer
	return st, nil
}

// listsKeep is how old the package lists may get for the daily check where they lie on flash (Entware).
const listsKeep = 7 * 24 * time.Hour

// freshenLists fetches the package lists for a check of what a package owns. Nobody else does: OpenWrt keeps
// them in RAM, so after a boot there are none, and an update of a package was never told. fetched says that
// what the package manager offers may have changed.
func (s *Server) freshenLists(ctx context.Context) (fetched bool, err error) {
	if s.updater.ListsFresh() {
		return false, nil
	}
	onFlash := s.detectedPlatform() == platform.Keenetic
	if onFlash {
		s.compAuto.mu.Lock()
		s.compLoadLocked()
		at := time.Unix(s.compAuto.file.ListsAt, 0)
		s.compAuto.mu.Unlock()
		if age := s.compNow().Sub(at); age >= 0 && age < listsKeep {
			return false, nil
		}
	}
	if _, err := s.refreshLists(ctx); err != nil {
		return false, err
	}
	if onFlash {
		s.compAuto.mu.Lock()
		s.compAuto.file.ListsAt = s.compNow().Unix()
		s.compSaveLocked()
		s.compAuto.mu.Unlock()
	}
	return true, nil
}

// selfStatusFresh is selfStatus for a check nobody watches: a packaged WayHop is compared with lists
// fetched for it. err says that they could not be.
func (s *Server) selfStatusFresh(ctx context.Context) (map[string]any, error) {
	out := s.selfStatus(ctx)
	if managed, _ := out["native_managed"].(bool); !managed {
		return out, nil
	}
	fetched, err := s.freshenLists(ctx)
	if fetched {
		out = s.selfStatus(ctx)
	}
	return out, err
}

// compRunCheck runs one component's check and records what it found. A newly seen update is told
// once (WayHop's own release is told by the bot's update check, so not here).
func (s *Server) compRunCheck(ctx context.Context, id string) {
	got, err := s.compCheck(ctx, id)
	now := s.compNow()
	news := false
	var from, to string
	s.compAuto.mu.Lock()
	s.compLoadLocked()
	st := s.compAuto.file.Components[id]
	st.Checked = now
	if err != nil {
		st.CheckErr = err.Error()
		st.Fails++
	} else {
		st.CheckErr, st.Fails = "", 0
		news = got.Available && (!st.Available || st.Latest != got.Latest)
		st.Current, st.Latest, st.Available, st.Managed = got.Current, got.Latest, got.Available, got.Managed
		from, to = got.Current, got.Latest
	}
	s.compAuto.file.Components[id] = st
	s.compSaveLocked()
	s.compAuto.mu.Unlock()
	if news && id != compSelfID {
		log.Printf("component update: %s %s available", compName(id), compVersions(from, to))
		if s.monitor != nil {
			s.monitor.RecordComponentUpdate(id, compName(id), compAvailable, compVersions(from, to), "")
		}
	}
}

// --- the install ------------------------------------------------------------------------------------

// compBusy is what holds every automatic install now.
func (s *Server) compBusy() string {
	switch {
	case s.liveRevision() != nil:
		return compHoldTest
	case s.applyInProgress.Load():
		return compHoldApply
	}
	return ""
}

// compRunningNow is what runs that an engine install restarts: the plugin connections running its
// binary and the bridge.
func (s *Server) compRunningNow(id string) compRunning {
	if s.compAuto.running != nil {
		return s.compAuto.running(id)
	}
	// Only the connections that run this engine's binary: a different connection that drops during
	// the settle time is not this install's fault, and counting it rolled back a good update
	// (review finding, 07.12).
	r := compRunning{Plugins: map[string]bool{}}
	if e := updater.EngineByID(id); e != nil && s.plugins != nil {
		r.Plugins = s.plugins.RunningByBin(e.BinName)
	}
	if id == tgBridgeEngineID {
		r.Bridge = s.tgBridgeStatus().Running
	}
	return r
}

// compHealthy names what ran before an install and does not run after it, or "" when everything
// runs again.
func compHealthy(before, after compRunning) string {
	var lost []string
	for id := range before.Plugins {
		if !after.Plugins[id] {
			lost = append(lost, id)
		}
	}
	sort.Strings(lost)
	if before.Bridge && !after.Bridge {
		lost = append(lost, "the Telegram bridge")
	}
	if len(lost) == 0 {
		return ""
	}
	return strings.Join(lost, ", ")
}

// restartEngineUsers restarts what runs an engine binary onto the file just installed: the plugin
// connections that use it and the Telegram bridge. It reports how many processes were restarted.
func (s *Server) restartEngineUsers(e updater.Engine) int {
	s.applyMu.Lock()
	n := s.restartEnginePluginsLocked(e)
	s.applyMu.Unlock()
	s.restartEngineBridge(e)
	return n
}

// restartEnginePluginsLocked restarts the plugin connections that run e's binary. Caller holds applyMu.
func (s *Server) restartEnginePluginsLocked(e updater.Engine) int {
	n := 0
	if s.plugins != nil {
		if n = s.plugins.StopByBin(e.BinName); n > 0 {
			s.plugins.Sync(s.plugins.Specs())
		}
	}
	return n
}

// restartEngineBridge restarts the Telegram bridge when e is its engine.
func (s *Server) restartEngineBridge(e updater.Engine) {
	// The Telegram bridge is a service, not a connection: StopByBin stopped it above and nothing in
	// Sync starts it again, so its own sync does (and starts one that was waiting for the binary).
	if e.ID == tgBridgeEngineID {
		s.syncTelegramBridge()
	}
}

// compInstallEngine installs tag of engine id by itself: the ordinary install (download, verify,
// swap, keeping the old binary), a restart of what uses it, a check that everything that ran before
// runs again, and the previous binary put back when it does not.
func (s *Server) compInstallEngine(ctx context.Context, id, from, tag string) (outcome, reason string) {
	e := updater.EngineByID(id)
	if e == nil && s.compAuto.install == nil {
		return compHeld, "unknown component"
	}
	var eng updater.Engine
	if e != nil {
		eng = *e
	}
	s.engineInstallMu.Lock()
	defer s.engineInstallMu.Unlock()
	// Held for the whole install, restart, check and any rollback, like an Apply: a Safe Test or an
	// Apply cannot start under it (their own lock waits, then says busy), and one that started after
	// compBusy() looked is seen here. Checking once before the download let a test started meanwhile
	// have its connections restarted, and rolled back, by the install (review finding, 07.12).
	if !s.applyMu.TryLock() {
		return compHeld, compHoldApply
	}
	defer s.applyMu.Unlock()
	if s.liveRevision() != nil {
		return compHeld, compHoldTest
	}
	before := s.compRunningNow(id)
	var err error
	if s.compAuto.install != nil {
		err = s.compAuto.install(ctx, id, tag)
	} else {
		_, err = s.updater.InstallWith(ctx, eng, tag, updater.InstallOptions{})
	}
	if err != nil {
		return compHeld, "the install failed: " + err.Error()
	}
	restart := func() {
		if s.compAuto.restart != nil {
			s.compAuto.restart(id)
			return
		}
		s.forgetCapabilities()
		s.restartEnginePluginsLocked(eng)
		s.restartEngineBridge(eng)
	}
	restart()
	_ = s.compSleep(ctx, compSettle)
	why := compHealthy(before, s.compRunningNow(id))
	if why == "" {
		if s.compAuto.commit != nil {
			s.compAuto.commit(id)
		} else {
			s.setUpdErr(id, "")
			s.updater.EngineCommit(eng)
		}
		return compInstalled, ""
	}
	rb := s.updater.EngineRollback
	if s.compAuto.rollback != nil {
		rb = func(updater.Engine) (bool, error) { return s.compAuto.rollback(id) }
	}
	rolled, rerr := rb(eng)
	if rerr != nil || !rolled {
		msg := "the previous build could not be put back"
		if rerr != nil {
			msg += ": " + rerr.Error()
		}
		return compHeld, fmt.Sprintf("%s did not run again on %s, and %s", why, tag, msg)
	}
	restart()
	return compRolledBack, fmt.Sprintf("%s did not run again on %s, so %s was put back", why, tag, orUnknown(from))
}

func orUnknown(v string) string {
	if v == "" {
		return "the previous build"
	}
	return v
}

// compAutoStep installs the updates that may go in by themselves now. Called inside the window only.
func (s *Server) compAutoStep(ctx context.Context) {
	c := s.config()
	for _, id := range compIDs {
		if id == "sing-box" || !c.Updater.ComponentAuto(id) || id == compSelfID {
			continue
		}
		st := s.compGet(id)
		if !st.Available || st.Latest == "" {
			continue
		}
		if st.Outcome == compRolledBack && st.Version == st.Latest {
			continue // told once: this version waits for an install by hand or a newer release
		}
		hold := ""
		switch {
		case st.Managed || s.feedOnly():
			hold = compHoldManaged
		case st.Current == "":
			hold = compHoldNoInstall
		default:
			hold = s.compBusy()
		}
		if hold != "" {
			s.noteCompOutcome(id, st.Current, st.Latest, compHeld, hold)
			continue
		}
		if !s.compTry(id, st.Latest) {
			continue
		}
		outcome, reason := s.compInstallEngine(ctx, id, st.Current, st.Latest)
		if outcome == compHeld && (reason == compHoldApply || reason == compHoldTest) {
			s.compUntry(id, st.Latest) // nothing was downloaded: the next tick in the window tries again
		}
		s.noteCompOutcome(id, st.Current, st.Latest, outcome, reason)
	}
	// WayHop itself last: a successful install restarts the daemon.
	if !c.Updater.ComponentAuto(compSelfID) {
		return
	}
	st := s.compGet(compSelfID)
	if !st.Available || st.Latest == "" {
		return
	}
	if st.Outcome == compRolledBack && sameRelease(st.Version, st.Latest) {
		return
	}
	hold := ""
	switch {
	case st.Managed || s.feedOnly():
		hold = compHoldManaged
	default:
		hold = s.compBusy()
	}
	if hold != "" {
		s.noteCompOutcome(compSelfID, st.Current, st.Latest, compHeld, hold)
		return
	}
	if !s.compTry(compSelfID, st.Latest) {
		return
	}
	s.compAuto.mu.Lock()
	s.compLoadLocked()
	s.compAuto.file.SelfPending = st.Latest
	s.compSaveLocked()
	s.compAuto.mu.Unlock()
	restarting, why := s.compSelfInstall(ctx, st.Latest)
	if restarting {
		return // the next start reads the supervisor's verdict (compSelfResult)
	}
	s.compAuto.mu.Lock()
	s.compAuto.file.SelfPending = ""
	s.compSaveLocked()
	s.compAuto.mu.Unlock()
	if why == "" {
		why = "the new build was not started"
	}
	s.noteCompOutcome(compSelfID, st.Current, st.Latest, compHeld, why)
}

// compTry reports whether an install of id's version may run now, and marks it as run: at most one
// attempt per version a day.
func (s *Server) compTry(id, ver string) bool {
	now := s.compNow()
	key := id + "@" + ver
	s.compAuto.mu.Lock()
	defer s.compAuto.mu.Unlock()
	if at, ok := s.compAuto.tried[key]; ok && now.Sub(at) < compCheckEvery-2*time.Hour {
		return false
	}
	if s.compAuto.tried == nil {
		s.compAuto.tried = map[string]time.Time{}
	}
	s.compAuto.tried[key] = now
	return true
}

// compUntry forgets an attempt that did not run, so it does not count against the day.
func (s *Server) compUntry(id, ver string) {
	s.compAuto.mu.Lock()
	defer s.compAuto.mu.Unlock()
	delete(s.compAuto.tried, id+"@"+ver)
}

// compSelfInstall swaps WayHop for tag through the update supervisor.
func (s *Server) compSelfInstall(ctx context.Context, tag string) (bool, string) {
	if s.compAuto.self != nil {
		return s.compAuto.self(ctx, tag)
	}
	if err := s.updateInFlight(); err != nil {
		return false, compHoldSelfBusy
	}
	repo := s.config().Updater.SelfRepo
	if repo == "" {
		repo = updater.DefaultSelfRepo
	}
	return s.autoInstallWhy(ctx, repo, tag)
}

// compSelfResult tells, once, what became of an automatic WayHop install the daemon restarted onto:
// the supervisor's verdict, or what runs now when there was no supervisor.
func (s *Server) compSelfResult() {
	s.compAuto.mu.Lock()
	s.compLoadLocked()
	f := s.compAuto.file
	s.compAuto.mu.Unlock()
	var res updatetx.Result
	var have bool
	if etc := s.updateDir(); etc != "" {
		res, have = updatetx.ReadResult(etc)
	}
	have = have && res.By == "auto-update" && res.At > f.SelfToldAt
	if f.SelfPending == "" {
		// This updater did not start an install: a result on disk is an earlier build's own update,
		// told by that build. Remember it as told rather than announcing it now (on the first start
		// of this build it announced "installed 0.5.12" for an update made days before).
		if have {
			s.compAuto.mu.Lock()
			s.compAuto.file.SelfToldAt = res.At
			s.compSaveLocked()
			s.compAuto.mu.Unlock()
		}
		return
	}
	tag := f.SelfPending
	if have && res.To != "" {
		tag = res.To
	}
	from := ""
	if have {
		from = releaseVersion(res.From)
	}
	outcome, reason := compInstalled, ""
	switch {
	case have && res.Result == "ok":
	case have:
		outcome, reason = compRolledBack, res.Reason
		if reason == "" {
			reason = "the new build did not answer"
		}
	case sameRelease(version.Version, tag):
	default:
		outcome, reason = compRolledBack, "WayHop "+version.Version+" runs after the restart, not "+tag
	}
	s.compAuto.mu.Lock()
	s.compAuto.file.SelfPending = ""
	if have {
		s.compAuto.file.SelfToldAt = res.At
	}
	s.compSaveLocked()
	s.compAuto.mu.Unlock()
	s.noteCompOutcome(compSelfID, from, tag, outcome, reason)
}

// --- the unapplied-changes reminder (C4B-U6) -------------------------------------------------------

// pendingWatch remembers since when saved changes wait unapplied. RAM only: a restart starts the
// count again rather than writing a timestamp to the flash every time something is saved.
type pendingWatch struct {
	since  time.Time // when this wait began
	base   string    // the applied revision it began over; an Apply starts a new wait
	told   string    // the saved revision last told
	toldAt time.Time
}

// step reports whether to tell now that changes have waited a day, and how long they have. It tells
// once per saved revision, and at most once a day while edits keep arriving.
func (pw *pendingWatch) step(now time.Time, pending bool, applied, saved string) (bool, time.Duration) {
	if !pending {
		*pw = pendingWatch{}
		return false, 0
	}
	if pw.since.IsZero() || pw.base != applied {
		*pw = pendingWatch{since: now, base: applied}
	}
	waited := now.Sub(pw.since)
	if waited < compPendingRemind || saved == pw.told {
		return false, waited
	}
	if !pw.toldAt.IsZero() && now.Sub(pw.toldAt) < compPendingRemind {
		return false, waited
	}
	pw.told, pw.toldAt = saved, now
	return true, waited
}

// rebase moves the wait onto a new applied revision without starting it again. A source update that
// went in by itself (feedApply) commits a new revision while the user's edits still wait; without this
// every automatic list update reset the count, and on a router whose feeds change twice a day the
// one-day reminder never fired.
func (pw *pendingWatch) rebase(from, to string) {
	if !pw.since.IsZero() && pw.base == from {
		pw.base = to
	}
}

// pendingRebase tells the unapplied-changes reminder that the applied revision moved from one
// revision to another by a source update only.
func (s *Server) pendingRebase(from, to string) {
	s.compAuto.mu.Lock()
	defer s.compAuto.mu.Unlock()
	s.compAuto.pend.rebase(from, to)
}

// compPendingState is the saved-vs-applied relation, without counting the changes.
func (s *Server) compPendingState() (pending bool, applied, saved string, ok bool) {
	if s.compAuto.pending != nil {
		return s.compAuto.pending()
	}
	if s.store == nil || s.liveRevision() != nil {
		return false, "", "", false // a Safe Test window is its own news
	}
	desired, err := s.captureDesiredSnapshot()
	if err != nil {
		return false, "", "", false
	}
	v := s.pendingView(desired)
	// The reminder is about saved edits; a WayHop update has its own review row.
	return v.EditsPending, v.AppliedRev, v.SavedRev, true
}

// compPendingStep tells the event log once when saved changes have waited unapplied for a day.
func (s *Server) compPendingStep() {
	pending, applied, saved, ok := s.compPendingState()
	if !ok {
		return
	}
	now := s.compNow()
	s.compAuto.mu.Lock()
	fire, waited := s.compAuto.pend.step(now, pending, applied, saved)
	s.compAuto.mu.Unlock()
	if !fire {
		return
	}
	h := int(waited / time.Hour)
	log.Printf("changes saved %d h ago are not applied yet", h)
	if s.monitor != nil {
		rev := saved
		if len(rev) > 12 {
			rev = rev[:12]
		}
		s.monitor.RecordPendingChanges(rev, fmt.Sprintf("%d h", h))
	}
}

// --- the loop ---------------------------------------------------------------------------------------

// compStep is one pass: the unapplied-changes reminder, the checks that are due, and, inside the
// window, the installs.
func (s *Server) compStep(ctx context.Context) {
	s.compPendingStep()
	c := s.config()
	if c.Demo {
		return // the demo downloads nothing, release lists included
	}
	now := s.compNow()
	for _, id := range compIDs {
		if !c.Updater.ComponentCheck(id) && !c.Updater.ComponentAuto(id) {
			continue
		}
		if st := s.compGet(id); !st.Checked.IsZero() && now.Sub(st.Checked) < st.checkAgainIn() {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 4*time.Minute) // the package lists come over a slow line too
		s.compRunCheck(cctx, id)
		cancel()
	}
	if inWindow(autoWindow(c.Updater), now, s.compZone()) {
		ictx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		s.compAutoStep(ictx)
		cancel()
	}
}

// AutoUpdateLoop runs the component updater: a daily check of every component, the installs that may
// go in by themselves inside the window, and the unapplied-changes reminder. The first check waits a
// while after the start, so a crash-looping release cannot hammer the release source on boot.
func (s *Server) AutoUpdateLoop(ctx context.Context) {
	if !s.config().Demo {
		s.compSelfResult()
	}
	if s.compSleep(ctx, compFirstDelay) != nil {
		return
	}
	for {
		s.compStep(ctx)
		if s.compSleep(ctx, compTick) != nil {
			return
		}
	}
}

// compNoteManual records an install from the Components page, so the row stops offering the update.
func (s *Server) compNoteManual(id, tag string) {
	s.compUpdate(id, func(st *compState) {
		if st.Latest != "" && (tag == st.Latest || sameRelease(tag, st.Latest)) {
			st.Available = false
		}
		st.Current = tag
		// A fork build is shown by its label, as the check shows it (compCheck).
		if v := updater.ParseVariant(tag); id == "sing-box" && v.IsFork() {
			st.Current = v.Label()
		}
	})
}

// --- the API ----------------------------------------------------------------------------------------

type compView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Check       bool   `json:"check"`
	Auto        bool   `json:"auto"`
	AutoAllowed bool   `json:"auto_allowed"`
	AutoDefault bool   `json:"auto_default"`
	Current     string `json:"current,omitempty"`
	Latest      string `json:"latest,omitempty"`
	Available   bool   `json:"available"`
	Managed     bool   `json:"managed,omitempty"`
	CheckedAt   int64  `json:"checked_at,omitempty"`
	CheckError  string `json:"check_error,omitempty"`
	Outcome     string `json:"outcome,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Version     string `json:"outcome_version,omitempty"`
	OutcomeAt   int64  `json:"outcome_at,omitempty"`
}

// compDemoState is what the demo's Components page shows: invented, since the demo checks nothing.
func compDemoState(id string, now time.Time) compState {
	at := now.Add(-3 * time.Hour).UnixMilli()
	switch id {
	case compSelfID:
		return compState{Current: version.Version, Latest: version.Version, Checked: now.Add(-2 * time.Hour)}
	case "sing-box":
		return compState{Current: "1.12.17", Latest: "1.12.18", Available: true, Checked: now.Add(-2 * time.Hour)}
	case tgBridgeEngineID:
		return compState{Current: "v2.5.8", Latest: "v2.5.9", Available: true, Checked: now.Add(-2 * time.Hour),
			Outcome: compHeld, Reason: compHoldTest, Version: "v2.5.9", OutcomeAt: at}
	}
	return compState{}
}

// handleComponentUpdates answers GET /api/updater/auto: the window and every component's settings,
// last check and last automatic install.
func (s *Server) handleComponentUpdates(w http.ResponseWriter, _ *http.Request) {
	c := s.config()
	now := s.compNow()
	out := make([]compView, 0, len(compIDs))
	for _, id := range compIDs {
		st := s.compGet(id)
		if c.Demo && st.Checked.IsZero() {
			st = compDemoState(id, now)
		}
		v := compView{ID: id, Name: compName(id), Check: c.Updater.ComponentCheck(id), Auto: c.Updater.ComponentAuto(id),
			AutoAllowed: id != "sing-box", AutoDefault: config.ComponentAutoDefault(id),
			Current: st.Current, Latest: st.Latest, Available: st.Available, Managed: st.Managed, CheckError: st.CheckErr,
			Outcome: st.Outcome, Reason: st.Reason, Version: st.Version, OutcomeAt: st.OutcomeAt}
		if !st.Checked.IsZero() {
			v.CheckedAt = st.Checked.UnixMilli()
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"window": autoWindow(c.Updater), "zone": localtz.Label(now.In(s.compZone())),
		"demo": c.Demo, "components": out,
	})
}

// handleComponentUpdatesPut answers PUT /api/updater/auto: one component's settings, or the window.
func (s *Server) handleComponentUpdatesPut(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID     string  `json:"id"`
		Check  *bool   `json:"check"`
		Auto   *bool   `json:"auto"`
		Window *string `json:"window"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body")
		return
	}
	if body.Window != nil {
		if _, _, ok := parseWindow(*body.Window); !ok {
			writeErr(w, http.StatusBadRequest, "the window must read HH:MM-HH:MM, with two different times")
			return
		}
	}
	if body.Check != nil || body.Auto != nil {
		known := false
		for _, id := range compIDs {
			known = known || id == body.ID
		}
		if !known {
			writeErr(w, http.StatusNotFound, "unknown component")
			return
		}
	}
	if body.ID == "sing-box" && body.Auto != nil && *body.Auto {
		writeErr(w, http.StatusBadRequest, "sing-box is never installed by itself: its install restarts the routing core")
		return
	}
	if body.ID == compSelfID && body.Auto != nil && *body.Auto {
		if code, msg := s.selfAutoRefusal(r.Context()); code != 0 {
			writeErr(w, code, msg)
			return
		}
	}
	s.cfgMu.Lock()
	prev := s.cfg.Updater
	// A fresh map every time: a config snapshot taken before this write keeps the old one intact.
	comps := make(map[string]config.ComponentUpdate, len(prev.Components)+1)
	for k, v := range prev.Components {
		comps[k] = v
	}
	if body.Check != nil || body.Auto != nil {
		cu := comps[body.ID]
		if body.Check != nil {
			v := *body.Check
			cu.Check = &v
		}
		if body.Auto != nil {
			v := *body.Auto
			cu.Auto = &v
		}
		comps[body.ID] = cu
	}
	s.cfg.Updater.Components = comps
	if body.ID == compSelfID && body.Auto != nil {
		s.cfg.Updater.AutoUpdate = *body.Auto // the older toggle reads the same answer
	}
	if body.Window != nil {
		s.cfg.Updater.AutoWindow = strings.TrimSpace(*body.Window)
	}
	err := s.cfg.Save()
	if err != nil {
		s.cfg.Updater = prev // keep memory == disk
	}
	s.cfgMu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "save failed: "+err.Error())
		return
	}
	s.handleComponentUpdates(w, r)
}
