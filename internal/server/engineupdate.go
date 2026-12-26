package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"wayhop/internal/changeset"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
	"wayhop/internal/version"
)

// engineupdate.go tells the operator that a new WayHop binary generates another configuration for the
// SAME saved state, and lets one Apply put it in service.
//
// Boot converges to the RECORDED materialization of the committed revision, so after an upgrade the
// router keeps running what the previous build generated (feed entries inside the core config, an
// "in order" group the core cannot move, ...). The saved state equals the applied one, so nothing was
// pending and the panel offered no Apply at all. Here, once per committed revision and binary, the
// committed desired state is materialized with this build the way an Apply would (capture +
// materialize, no `sing-box check`, nothing executed) and the planes are compared with the record.
// A difference is one synthetic review row ("WayHop update") that Review & Apply lists, counts and
// applies like any change.
//
// The revision a build records carries the build's identity (appliedRevision.Build): a record this
// build wrote is what it generates, so the comparison only ever runs for a record of another build, and
// a comparison that finds them equal stamps the record so later starts skip it too.

const (
	// engineUpdateRowID is the synthetic row's id; also its UndoBlocked code and its Source.
	engineUpdateRowID  = "wayhop_update"
	engineUpdateImpact = "The new version generates a different configuration; applying it starts using it."
	// The same row after a KeeneticOS update (or its WireGuard component): keeneticTakeover.
	keeneticTakeoverImpact = "The router's own AmneziaWG can now run connections that run on amneziawg-go; applying moves them to it."
	// engineCheckDelay lets boot settle (converge, core start, the first health round) before the one
	// capture the check costs.
	engineCheckDelay = 45 * time.Second
	// engineCheckRetry is the wait before trying again when an Apply holds the lock or a capture failed.
	engineCheckRetry = 2 * time.Minute
	// engineCheckRetryMax caps the wait between tries of a comparison that keeps failing for the same
	// record (an access policy deleted in the router's own UI, a profile this build refuses). Such a
	// failure does not pass with time, and each try is a capture and a compile under the Apply lock.
	engineCheckRetryMax = 6 * time.Hour
)

// engineRetryWait is the wait after the fails-th failed comparison in a row of one record: doubled
// each time, up to engineCheckRetryMax.
func engineRetryWait(fails int) time.Duration {
	d := engineCheckRetry
	for i := 1; i < fails && d < engineCheckRetryMax; i++ {
		d *= 2
	}
	if d > engineCheckRetryMax {
		d = engineCheckRetryMax
	}
	return d
}

// Planes the comparison names.
const (
	enginePlaneCore    = "core"
	enginePlaneKernel  = "kernel"
	enginePlanePlugins = "plugins"
	enginePlaneNative  = "native"
)

// engineUpdateView is what /api/state, /api/changeset and the plan say about it.
type engineUpdateView struct {
	Pending      bool     `json:"pending"`
	Planes       []string `json:"planes"`
	MayInterrupt bool     `json:"may_interrupt"`
	Restarts     []string `json:"restarts,omitempty"`
	Version      string   `json:"version"`
	// Firmware: not a new WayHop but a newer KeeneticOS, which now runs these connections itself.
	Firmware []string `json:"firmware,omitempty"`
}

// engineUpdateBox is the cached verdict and its test hooks (nil in production).
type engineUpdateBox struct {
	mu      sync.Mutex
	key     string // engineKey of the committed revision the verdict is about
	planes  []string
	known   bool     // the verdict for key was computed (planes empty = no update)
	moved   []string // ids KeeneticOS itself can run now, when that is why the check ran (keeneticTakeover)
	running bool
	enabled bool // set by StartApply: the background check only runs in a started daemon
	ctx     context.Context
	checks  int // materializations run (tests: never one per poll)

	failKey  string        // the record whose comparison failed last
	fails    int           // and how many times in a row
	retryIn  time.Duration // the wait the last engineCheck that reported retry asked for
	retrySeq int           // bumped by every check that starts: a retry still waiting is then stale

	delay   time.Duration                                             // 0: engineCheckDelay
	build   func() string                                             // engineBuildID
	compute func(context.Context, *appliedRevision) ([]string, error) // engineDiff
	after   func(time.Duration) <-chan time.Time                      // time.After, for the retry wait
}

var (
	engineBuildOnce sync.Once
	engineBuildVal  string
)

// engineBuildID names this binary: its stamped identity plus the executable's size and mtime. Dev
// builds share version and commit ("0.5.12", "unknown"), and a router is often given one of those, so
// the stamp alone would call two different generators the same build.
func engineBuildID() string {
	engineBuildOnce.Do(func() {
		id := version.Version + "+" + version.Commit + "+" + version.Date
		if exe, err := os.Executable(); err == nil {
			if st, err := os.Stat(exe); err == nil {
				id += "+" + strconv.FormatInt(st.Size(), 10) + "@" + strconv.FormatInt(st.ModTime().Unix(), 10)
			}
		}
		engineBuildVal = id
	})
	return engineBuildVal
}

func (s *Server) engineBuild() string {
	if s.engineUpd.build != nil {
		return s.engineUpd.build()
	}
	return engineBuildID()
}

func (s *Server) engineKey(c *appliedRevision) string {
	return c.Rev + "@" + strconv.FormatInt(c.At, 10) + "#" + s.engineBuild()
}

// engineCommittedKnown is the committed revision when the check can judge it, else nil.
func engineCommittedKnown(c *appliedRevision) bool {
	return c != nil && c.Desired != nil && c.Materialization.known() && !materializationIsDemo(&c.Materialization)
}

// engineUpdate is the cached verdict for what the router runs now, nil when there is no update (or it
// is not known yet). Cheap: no capture, no compile; safe on every poll.
func (s *Server) engineUpdate() *engineUpdateView {
	if s.config().Demo || s.liveRevision() != nil {
		return nil // a Test runs this build's output already; its Keep or rollback re-judges
	}
	c := s.committedRevision()
	if !engineCommittedKnown(c) {
		return nil
	}
	key, sameBuild := s.engineKey(c), c.Build == s.engineBuild()
	s.engineUpd.mu.Lock()
	defer s.engineUpd.mu.Unlock()
	if !s.engineUpd.known || s.engineUpd.key != key || len(s.engineUpd.planes) == 0 {
		return nil
	}
	v := engineView(s.engineUpd.planes)
	if sameBuild {
		if v.Firmware = pluginConnections(c, s.engineUpd.moved); len(v.Firmware) == 0 {
			return nil
		}
	}
	return v
}

// pluginConnections is those of ids that c's record runs on amneziawg-go (all of them for nil).
func pluginConnections(c *appliedRevision, ids []string) []string {
	target := c.Materialization.nativeTarget()
	if target == nil {
		return nil
	}
	var out []string
	for _, d := range target.Decisions {
		if d.Path == nativeplan.PathEnginePlugin && (ids == nil || containsString(ids, d.EndpointID)) {
			out = append(out, d.EndpointID)
		}
	}
	return out
}

// keeneticTakeover is the connections c's record runs on amneziawg-go that this KeeneticOS runs itself:
// it was updated, or its WireGuard component installed, after that Apply. Either restarts the router and
// with it this daemon, so the check after a start sees it. Without it nothing was pending after the
// update the review had asked for, and the connections stayed on the plugin until some other edit.
func (s *Server) keeneticTakeover(c *appliedRevision) []string {
	if s.detectedPlatform() != platform.Keenetic || !engineCommittedKnown(c) {
		return nil
	}
	was := pluginConnections(c, nil)
	if len(was) == 0 {
		return nil
	}
	capset := s.capabilitySet(context.Background(), false)
	lane := nativeplan.KeeneticUserspace(&c.Desired.Profile, capset)
	var out []string
	for _, e := range c.Desired.Profile.Endpoints {
		// A probe that failed also leaves a connection out of the lane; only a router that answered counts.
		if _, plugin := lane[e.ID]; plugin || !containsString(was, e.ID) ||
			!capset.Usable(platform.NativeOperationCapabilityID(string(e.Protocol), platform.NativeCreate)) ||
			!capset.Usable(platform.NativeOperationCapabilityID(string(e.Protocol), platform.NativeRemove)) {
			continue
		}
		out = append(out, e.ID)
	}
	return out
}

// engineView describes a verdict that found planes differing.
func engineView(planes []string) *engineUpdateView {
	v := &engineUpdateView{Pending: true, Planes: append([]string(nil), planes...), Version: version.Version}
	for _, p := range planes {
		switch p {
		case enginePlaneCore:
			v.MayInterrupt = true
			v.Restarts = append(v.Restarts, changeset.RestartsCore)
		case enginePlaneNative, enginePlanePlugins:
			v.MayInterrupt = true
			if !containsString(v.Restarts, changeset.RestartsTunnel) {
				v.Restarts = append(v.Restarts, changeset.RestartsTunnel)
			}
		case enginePlaneKernel:
			v.Restarts = append(v.Restarts, changeset.RestartsDatapath)
		}
	}
	return v
}

// engineChange is the review row for v.
func engineChange(v *engineUpdateView) changeset.Change {
	c := changeset.Change{
		ID: engineUpdateRowID, ObjectType: "engine", ObjectName: "WayHop " + v.Version,
		Action: changeset.ActionModified, Field: "Generated configuration",
		Source: engineUpdateRowID, Subsystem: changeset.SubEngine,
		Impact: engineUpdateImpact, RequiresApply: true, MayInterrupt: v.MayInterrupt, Rollbackable: true,
		UndoBlocked: engineUpdateRowID,
	}
	if len(v.Firmware) > 0 {
		c.ObjectName, c.Impact = "KeeneticOS", keeneticTakeoverImpact
	}
	if len(v.Restarts) > 0 {
		c.RequiresServiceRestart, c.Restarts = true, v.Restarts[0]
	}
	return c
}

// enableEngineCheck turns the background check on for this daemon (StartApply) and schedules the
// first one after boot has settled.
func (s *Server) enableEngineCheck(ctx context.Context) {
	if s.config().Demo {
		return
	}
	s.engineUpd.mu.Lock()
	s.engineUpd.enabled, s.engineUpd.ctx = true, ctx
	delay := s.engineUpd.delay
	s.engineUpd.mu.Unlock()
	if delay <= 0 {
		delay = engineCheckDelay
	}
	go func() {
		select {
		case <-ctx.Done():
		case <-time.After(delay):
			s.kickEngineCheck()
		}
	}()
}

// kickEngineCheck runs engineCheck in the background unless one is running. After an Apply or a Keep
// the stamp settles it without a capture; after a rollback the cached verdict still holds.
func (s *Server) kickEngineCheck() {
	s.engineUpd.mu.Lock()
	if !s.engineUpd.enabled || s.engineUpd.running {
		s.engineUpd.mu.Unlock()
		return
	}
	s.engineUpd.running = true
	// A retry an earlier check left waiting is superseded by this one: without this every kick that
	// arrives during a wait (an Apply ending, a rollback) would add one more retry chain.
	s.engineUpd.retrySeq++
	seq := s.engineUpd.retrySeq
	ctx := s.engineUpd.ctx
	s.engineUpd.mu.Unlock()
	go func() {
		retry := s.engineCheck(ctx)
		s.engineUpd.mu.Lock()
		s.engineUpd.running = false
		wait, after := s.engineUpd.retryIn, s.engineUpd.after
		s.engineUpd.mu.Unlock()
		if !retry || ctx.Err() != nil {
			return
		}
		if wait <= 0 {
			wait = engineCheckRetry
		}
		if after == nil {
			after = time.After
		}
		select {
		case <-ctx.Done():
		case <-after(wait):
			s.engineUpd.mu.Lock()
			stale := s.engineUpd.retrySeq != seq
			s.engineUpd.mu.Unlock()
			if !stale {
				s.kickEngineCheck()
			}
		}
	}()
}

// engineCheck judges the committed revision once per (revision, build). It reports whether it should
// be tried again later (the lock was busy or the router state could not be read).
func (s *Server) engineCheck(ctx context.Context) (retry bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s.config().Demo || s.store == nil {
		return false
	}
	c := s.committedRevision()
	if !engineCommittedKnown(c) || (c.Build == s.engineBuild() && len(s.keeneticTakeover(c)) == 0) {
		return false
	}
	key := s.engineKey(c)
	s.engineUpd.mu.Lock()
	done := s.engineUpd.known && s.engineUpd.key == key
	s.engineUpd.mu.Unlock()
	if done {
		return false
	}
	// A Test runs this build's output; an Apply is about to replace the record; routing switched off
	// cannot be applied. Each of them kicks the check again when it ends.
	if s.liveRevision() != nil || s.applyInProgress.Load() || s.routingIsOff() {
		return false
	}
	if !s.lockApply(ctx) {
		s.engineUpd.mu.Lock()
		s.engineUpd.retryIn = engineCheckRetry
		s.engineUpd.mu.Unlock()
		return true
	}
	defer s.applyMu.Unlock()
	c = s.committedRevision() // re-read under the lock: an Apply may have landed meanwhile
	if !engineCommittedKnown(c) || s.liveRevision() != nil {
		return false
	}
	var moved []string
	if c.Build == s.engineBuild() {
		if moved = s.keeneticTakeover(c); len(moved) == 0 {
			return false
		}
	}
	key = s.engineKey(c)
	started := time.Now()
	compute := s.engineDiff
	if s.engineUpd.compute != nil {
		compute = s.engineUpd.compute
	}
	s.engineUpd.mu.Lock()
	s.engineUpd.checks++
	s.engineUpd.mu.Unlock()
	planes, err := compute(ctx, c)
	if err != nil {
		// Tried again, since a router that could not be read answers later; but with a growing wait,
		// and said once: a record that cannot be generated again stays that way until the next Apply.
		s.engineUpd.mu.Lock()
		if s.engineUpd.failKey != key {
			s.engineUpd.failKey, s.engineUpd.fails = key, 0
		}
		s.engineUpd.fails++
		fails := s.engineUpd.fails
		s.engineUpd.retryIn = engineRetryWait(fails)
		s.engineUpd.mu.Unlock()
		if fails == 1 {
			log.Printf("engine update: the committed configuration could not be generated again: %v (tried again with a growing wait, up to %s)", err, engineCheckRetryMax)
		}
		return true
	}
	s.engineUpd.mu.Lock()
	s.engineUpd.key, s.engineUpd.planes, s.engineUpd.known, s.engineUpd.moved = key, planes, true, moved
	s.engineUpd.failKey, s.engineUpd.fails = "", 0
	s.engineUpd.mu.Unlock()
	if len(planes) > 0 && len(moved) > 0 {
		log.Printf("engine update: KeeneticOS now runs %s itself, without amneziawg-go; one Apply moves them", strings.Join(moved, ", "))
		return false
	}
	if len(planes) > 0 {
		log.Printf("engine update: WayHop %s generates another configuration (%s) than the one applied; one Apply puts it in service (%d ms)",
			version.Version, strings.Join(planes, ", "), time.Since(started).Milliseconds())
		return false
	}
	log.Printf("engine update: WayHop %s generates the applied configuration unchanged (%d ms)", version.Version, time.Since(started).Milliseconds())
	s.stampCommittedBuild(c)
	return false
}

// stampCommittedBuild records that this build generates c as recorded, so the next start skips the
// check. One small record write (the blobs are unchanged).
func (s *Server) stampCommittedBuild(c *appliedRevision) {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	if !sameRevision(rec.Committed, c) {
		return
	}
	stamped := *rec.Committed
	stamped.Build = s.engineBuild()
	rec.Committed = &stamped
	s.persistLocked()
}

// engineDiff materializes c's desired state with this build, as an Apply would, and names the planes
// in which the result differs from c's recorded materialization. Read-only: one capture, one compile.
// Caller holds applyMu.
func (s *Server) engineDiff(ctx context.Context, c *appliedRevision) ([]string, error) {
	snap, err := newDesiredSnapshot(c.Desired.Config, c.Desired.Profile, 0)
	if err != nil {
		return nil, err
	}
	if err := snap.Profile.Validate(); err != nil {
		return nil, fmt.Errorf("the configuration is invalid: %w", err)
	}
	host, native, err := s.captureForApply(ctx, snap)
	if err != nil {
		return nil, fmt.Errorf("the router state could not be read: %w", err)
	}
	ndmPolicies := applyNDMPolicies(snap.Config, native)
	if missing := missingNDMPolicies(&snap.Profile, ndmPolicies); len(missing) > 0 {
		return nil, fmt.Errorf("access policies missing: %s", strings.Join(missing, ", "))
	}
	var kernelOptions *pbr.Options
	if mode := desiredRoutingMode(snap.Config); mode == "hybrid" || mode == "fast" {
		options := s.pbrCompileOptions(snap.Config)
		options.NDMPolicies = ndmPolicies
		options.ElectedMembers = s.electedPins(&snap.Profile)
		options, _ = kernelOffloadForHost(options, host.Host)
		kernelOptions = &options
	}
	previous := &c.Materialization
	m, _, err := materialize(materializeInput{
		desired: snap, host: host, native: native, previous: previous, kernelOptions: kernelOptions,
		ndmPolicies: ndmPolicies, listNames: committedListNames(previous, &snap.Profile),
	})
	if err != nil {
		_, detail, _ := materializeFailure(err)
		return nil, fmt.Errorf("the configuration cannot be built: %s", detail)
	}
	return materializationPlanesDiffer(previous, &m, &snap.Profile), nil
}

// materializationPlanesDiffer names the planes next installs differently from prev, leaving out what
// is evidence of the capture or of the build rather than something installed: tool identities, the
// kernel rendering where a start brings it up to date by itself (rerenderKernelArtifact) and its
// retire list, the device the elector currently holds a group's table on, and the native capture
// evidence (nativeTargetDiff). profile is the one both were made from.
func materializationPlanesDiffer(prev, next *executionMaterializationV1, profile *model.Profile) []string {
	var out []string
	if prev.Core.Action != next.Core.Action || !bytes.Equal(prev.Core.Config, next.Core.Config) || feedRuleSetsDiffer(prev, next) {
		out = append(out, enginePlaneCore)
	}
	if prev.Kernel.Action != next.Kernel.Action || !sameJSON(kernelPlanForCompare(prev.Kernel.Plan), kernelPlanForCompare(next.Kernel.Plan)) ||
		kernelProgramOutdated(prev, profile) {
		out = append(out, enginePlaneKernel)
	}
	if prev.PluginAction != next.PluginAction || !sameJSON(prev.Plugins, next.Plugins) {
		out = append(out, enginePlanePlugins)
	}
	if diff := nativeTargetDiff(prev.nativeTarget(), next.nativeTarget()); len(diff) > 0 {
		log.Printf("engine update: the native plan differs in %s", strings.Join(diff, ", "))
		out = append(out, enginePlaneNative)
	}
	return out
}

// kernelProgramOutdated reports a kernel plane whose plan is still right and whose program is not: this
// build renders another one from it, and no start puts that one in. A KeeneticOS plane runs the stored
// program until an Apply, and so does the fast DNS plane on OpenWrt (staleFastPlan). Judged by the plan
// alone, a fix in the program was announced nowhere, and with nothing pending there was no Apply to press.
func kernelProgramOutdated(m *executionMaterializationV1, profile *model.Profile) bool {
	if m.Kernel.Action != ExecutionEnsurePresent || m.Kernel.Plan == nil {
		return false
	}
	if m.Kernel.Ipset == nil {
		return staleFastPlan(m.Kernel)
	}
	stored := *m.Kernel.Ipset
	// What the record does not keep of the options comes from where the Apply took it.
	io := keeneticStoredPBROptions(stored)
	of := keeneticPBROptionsFor(stored.WANIface, profile)
	io.DNSIntercept, io.DNSRejectEncrypted = of.DNSIntercept, of.DNSRejectEncrypted
	io.MasqDevices = keeneticUserspaceDevices(m.Native)
	now, err := buildKeeneticKernelIpsetArtifact(m.Kernel.Plan, exactKernelOptions(), io, stored)
	return err == nil && !sameKeeneticProgram(&stored, now)
}

// kernelPlanForCompare is p without the elector's current choice: an egress whose table may sit on
// several devices names the one held now in Iface, which follows failover, not the build.
func kernelPlanForCompare(p *pbr.Plan) *pbr.Plan {
	if p == nil {
		return nil
	}
	c := *p
	c.Egresses = append([]pbr.Egress(nil), p.Egresses...)
	for i := range c.Egresses {
		if len(c.Egresses[i].Ifaces) > 0 {
			c.Egresses[i].Iface = ""
		}
	}
	return &c
}

func sameJSON(a, b any) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}
