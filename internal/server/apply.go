package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/failsafe"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/netvpn"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// POST /api/apply is the one place the router is mutated for a configuration change. The pipeline
// (see docs/APPLY_REDESIGN.md in the development repository): rev check → plan (blockers, acknowledgements) → ONE host capture →
// materialize → `sing-box check` → execute make-before-break → postcheck → save (persist + commit)
// or Test (arm the fail-safe + record live). Every refusal names its cause; every failure after a
// mutation says whether the previous state was restored.

// applyLockWait bounds how long an Apply waits for a concurrent one before answering 503 BUSY.
const applyLockWait = 20 * time.Second

// applyDetachedTimeout bounds the part of an Apply that changes the router, which runs detached from
// the request that asked for it (see runApply). Generous: every adapter command has its own, much
// shorter, timeout, so this only ends a run that is stuck, and ending it means a rollback.
const applyDetachedTimeout = 10 * time.Minute

// applyRequest is the lenient POST /api/apply body. Everything is optional; a missing body is
// {save:false}. Unknown fields are ignored.
type applyRequest struct {
	Save   bool     `json:"save"`
	Rev    string   `json:"rev"`
	Ack    []string `json:"ack"`
	Detail bool     `json:"detail"`
	// SwitchOn applies the saved configuration while WayHop's routing is switched off, switching it
	// on when the Apply works (applyoff.go). Without it an Apply is refused while routing is off.
	// Ignored while routing is on.
	SwitchOn bool `json:"switch_on"`
}

// decodeApplyRequest reads the body leniently: empty → defaults, malformed JSON → an error the
// handler answers with 400.
func decodeApplyRequest(r io.Reader) (applyRequest, error) {
	var req applyRequest
	if r == nil {
		return req, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return req, fmt.Errorf("read body: %w", err)
	}
	if strings.TrimSpace(string(raw)) == "" {
		return req, nil
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return applyRequest{}, fmt.Errorf("invalid JSON body: %w", err)
	}
	return req, nil
}

// Apply refusal/failure codes.
const (
	applyCodeInvalidRequest = "INVALID_REQUEST"
	applyCodeRevStale       = "REV_STALE"
	applyCodeAckRequired    = "ACK_REQUIRED"
	applyCodeBlocked        = "BLOCKED"
	applyCodeInvalidConfig  = "INVALID_CONFIG"
	applyCodeNoSpace        = "NO_SPACE"
	applyCodeApplyFailed    = "APPLY_FAILED"
	applyCodeBusy           = "BUSY"
	// applyCodeRollbackOutstanding is Keep refused while a failed rollback of the Test is unfinished.
	applyCodeRollbackOutstanding = "ROLLBACK_OUTSTANDING"
	// applyCodeWindowChanged is Keep or Roll back of a named test Apply when a newer Test runs in its
	// place: it decides nothing, since nobody was asked about the newer one.
	applyCodeWindowChanged = "WINDOW_CHANGED"
)

// coreCheckRefusal words a core check that did not pass. A full disk is no fault of the configuration:
// reported as sing-box's rejection, it sent the operator looking for a broken rule.
func coreCheckRefusal(err error) *applyError {
	var full coreNoSpaceError
	if errors.As(err, &full) || errors.Is(err, syscall.ENOSPC) {
		return &applyError{Status: http.StatusInsufficientStorage, Code: applyCodeNoSpace, Stage: "check",
			Message: outputTail(err.Error(), 2048),
			Remedy:  "Free some space on the router, then apply again; the running configuration was not touched."}
	}
	if errors.Is(err, syscall.EROFS) {
		return &applyError{Status: http.StatusInsufficientStorage, Code: applyCodeNoSpace, Stage: "check",
			Message: outputTail(err.Error(), 2048),
			Remedy:  "The router's storage is read-only: restart the router, then apply again; the running configuration was not touched."}
	}
	if errors.Is(err, errCoreNotFound) {
		// Nothing was checked, so no rule is wrong.
		return &applyError{Status: http.StatusBadRequest, Code: applyCodeInvalidConfig, Stage: "check",
			Message: "sing-box is not installed", Detail: outputTail(err.Error(), 2048),
			Remedy: "Install sing-box on the Components page."}
	}
	return &applyError{Status: http.StatusBadRequest, Code: applyCodeInvalidConfig, Stage: "check",
		Message: "sing-box rejected the generated config", Detail: outputTail(err.Error(), 2048),
		Remedy: "Fix the connection or rule named in the output; the running configuration was not touched."}
}

// coreRefusedAt is how the core says which connection it cannot use: by its place in the config
// ("initialize outbound[2]: …", "outbounds[2].transport: …").
var coreRefusedAt = regexp.MustCompile(`\b(outbound|endpoint)s?\[(\d+)\]`)

// coreRefusedName is the name of the connection a failed check is about, "" when it is about none.
func coreRefusedName(output string, conf []byte, p *model.Profile) string {
	at := coreRefusedAt.FindStringSubmatch(output)
	if at == nil {
		return ""
	}
	type tagged []struct {
		Tag string `json:"tag"`
	}
	var c struct{ Outbounds, Endpoints tagged }
	if json.Unmarshal(conf, &c) != nil {
		return ""
	}
	in := c.Outbounds
	if at[1] == "endpoint" {
		in = c.Endpoints
	}
	i, err := strconv.Atoi(at[2])
	if err != nil || i >= len(in) {
		return ""
	}
	e := p.EndpointByID(in[i].Tag)
	if e == nil {
		return ""
	}
	return nameOrID(e.Name, e.ID)
}

// applyError is a refusal or failure with everything the operator needs to act on it.
type applyError struct {
	Status     int
	Code       string
	Message    string // human "error"
	Detail     string // tool output tail / adapter error
	Remedy     string
	Stage      string
	RolledBack *bool
	Plan       *Plan
	Findings   []Finding
}

func (e *applyError) Error() string { return e.Code + ": " + e.Message }

// body is the JSON the client receives.
func (e *applyError) body() map[string]any {
	out := map[string]any{"code": e.Code, "error": e.Message}
	if e.Detail != "" {
		out["detail"] = e.Detail
	}
	if e.Remedy != "" {
		out["remedy"] = e.Remedy
	}
	if e.Stage != "" {
		out["stage"] = e.Stage
	}
	if e.RolledBack != nil {
		out["rolled_back"] = *e.RolledBack
	}
	if e.Plan != nil {
		out["plan"] = e.Plan
	}
	if e.Findings != nil {
		out["findings"] = e.Findings
	}
	return out
}

// applySummary says, per plane, what the router now runs.
type applySummary struct {
	Core    string `json:"core"`
	Kernel  string `json:"kernel"`
	Native  string `json:"native"`
	Plugins string `json:"plugins"`
}

// applyResult is the 200 body.
type applyResult struct {
	Applied    bool             `json:"applied"`
	OK         bool             `json:"ok"`
	Saved      bool             `json:"saved"`
	Rev        string           `json:"rev"`
	DurationMS int64            `json:"duration_ms"`
	Failsafe   failsafe.Status  `json:"failsafe"`
	Summary    applySummary     `json:"summary"`
	Problems   []map[string]any `json:"problems"`
	Warnings   []string         `json:"warnings"`
}

// handleApply is POST /api/apply.
func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	req, err := decodeApplyRequest(r.Body)
	if err != nil {
		writeJSONNoStore(w, http.StatusBadRequest, map[string]any{"code": applyCodeInvalidRequest, "error": err.Error()})
		return
	}
	result, applyErr := s.runApply(r.Context(), req)
	if applyErr != nil {
		writeJSONNoStore(w, applyErr.Status, applyErr.body())
		return
	}
	writeJSONNoStore(w, http.StatusOK, result)
}

// lockApply takes applyMu, giving up after applyLockWait so a client is told the daemon is busy
// instead of hanging behind a long Apply.
func (s *Server) lockApply(ctx context.Context) bool {
	deadline := time.Now().Add(applyLockWait)
	for {
		if s.applyMu.TryLock() {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// setStage publishes the current Apply step for GET /api/apply/status.
func (s *Server) setStage(stage string) {
	s.applyStage.Store(stage)
}

// currentStage returns the current Apply step ("" when idle).
func (s *Server) currentStage() string {
	if v, ok := s.applyStage.Load().(string); ok {
		return v
	}
	return ""
}

// runApply is the Apply pipeline. It returns either a result (200) or an applyError.
func (s *Server) runApply(ctx context.Context, req applyRequest) (*applyResult, *applyError) {
	started := time.Now()
	if !s.lockApply(ctx) {
		return nil, &applyError{Status: http.StatusServiceUnavailable, Code: applyCodeBusy,
			Message: "another Apply is still running", Remedy: "Wait for it to finish and try again."}
	}
	defer s.applyMu.Unlock()
	s.applyInProgress.Store(true)
	s.cancelThroughput() // a download through tunnels this Apply may remove, holding the speed slot
	s.setStage("plan")
	defer func() {
		s.applyInProgress.Store(false)
		s.setStage("")
		if s.monitor != nil {
			s.monitor.CheckNow() // new connections carry traffic only once one of them is known to work
		}
	}()

	// Routing switched off: an Apply would put WayHop's routing back without anyone deciding to.
	// Switching on restores the committed configuration; the change is applied after that. Or the
	// operator decides it here: switch_on applies the saved configuration from the off state and
	// switches routing on only if that works (applyoff.go).
	fromOff := s.routingOffRecord()
	if fromOff != nil && !req.SwitchOn {
		return nil, &applyError{Status: http.StatusConflict, Code: routingCodeOff,
			Message: "WayHop's routing is switched off",
			Remedy:  routingOffRemedy}
	}
	desired, err := s.captureDesiredSnapshot()
	if err != nil {
		return nil, &applyError{Status: http.StatusServiceUnavailable, Code: applyCodeBusy,
			Message: "the saved configuration is changing", Detail: err.Error(), Remedy: "Try again in a moment."}
	}
	if req.Rev != "" && req.Rev != desired.DesiredRev {
		plan, planErr := s.buildPlan(ctx, false)
		e := &applyError{Status: http.StatusConflict, Code: applyCodeRevStale,
			Message: "the configuration changed since you reviewed it", Remedy: "Look at the updated review and apply again."}
		if planErr == nil {
			e.Plan = &plan
		}
		return nil, e
	}
	// An invalid profile cannot be generated: say what is wrong with it rather than which router
	// capability it would need.
	if err := desired.Profile.Validate(); err != nil {
		return nil, &applyError{Status: http.StatusBadRequest, Code: applyCodeInvalidConfig, Stage: "profile",
			Message: "the configuration is invalid", Detail: err.Error(),
			Remedy: "Correct or disable the object named in the detail."}
	}
	// Acknowledging and applying is one round trip: merge first, judge after.
	s.setAcks(req.Ack, true)
	plan, err := s.buildPlan(ctx, false)
	if err != nil {
		return nil, &applyError{Status: http.StatusServiceUnavailable, Code: applyCodeBusy,
			Message: "the plan could not be built", Detail: err.Error()}
	}
	if blockers := plan.blockers(); len(blockers) > 0 {
		return nil, &applyError{Status: http.StatusUnprocessableEntity, Code: applyCodeBlocked,
			Message: "this router cannot run the configuration as saved: " + strings.Join(findingTitles(blockers), "; "),
			Remedy:  "Change the setting; there is no override.", Findings: blockers}
	}
	if unacked := plan.unacked(); len(unacked) > 0 {
		return nil, &applyError{Status: http.StatusConflict, Code: applyCodeAckRequired,
			Message: "some settings will not take full effect and have not been acknowledged: " + strings.Join(findingTitles(unacked), "; "),
			Remedy:  "Tick the acknowledgements in the review and apply again.", Findings: unacked}
	}

	demo := desired.Config.Demo
	if fromOff != nil && !demo && s.unfinishedApply() != nil {
		// An earlier attempt to switch on is still there: back to the off state this one starts from. Where
		// that fails again this Apply goes ahead over it, as the only other way on.
		s.setStage("rollback")
		undoCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), routingSwitchTimeout)
		held, err := s.removeForOffLocked(undoCtx, s.productionExecOps(), fromOff, fromOff.runRevs(s.committedRevision())...)
		cancel()
		fromOff = withKillSwitchHeld(fromOff, held)
		if err != nil {
			log.Printf("apply: the earlier attempt to switch routing on could not be undone first: %v", err)
		} else if was := s.routingOffRecord(); was.Error != "" || was.KillSwitchHeld != held {
			// On record now: this Apply may yet be refused with nothing changed, and the switch would go on
			// showing that attempt's failure, or no hold where there is one.
			fromOff = withRoutingError(fromOff, "")
			s.publishRoutingOff(fromOff, false)
		}
	}

	// ONE host capture, inside applyMu, used consistently for the rest of this Apply.
	s.setStage("capture")
	host, nativeCapture, captureErr := s.captureForApply(ctx, desired)
	if captureErr != nil {
		rolledBack := true // nothing was touched
		return nil, &applyError{Status: http.StatusInternalServerError, Code: applyCodeApplyFailed, Stage: "capture",
			Message: "the router state could not be read, nothing was changed", Detail: captureErr.Error(),
			Remedy: "Check the router tools named in the detail and try again.", RolledBack: &rolledBack}
	}

	// The marks every plane is compiled with are the ones THIS capture read: the review checked the
	// policies a moment ago, but NDM may have dropped or renumbered one since, and a list compiled
	// against a stale mark would route by a rule that is gone.
	ndmPolicies := applyNDMPolicies(desired.Config, nativeCapture)
	if missing := missingNDMPolicies(&desired.Profile, ndmPolicies); len(missing) > 0 {
		rolledBack := true // nothing was touched
		return nil, &applyError{Status: http.StatusUnprocessableEntity, Code: applyCodeBlocked, Stage: "capture",
			Message:    "routing lists are sent to access policies this router does not have: " + strings.Join(missing, ", "),
			Remedy:     "Review again: send each list to an existing access policy, or point it at a connection.",
			RolledBack: &rolledBack}
	}

	s.setStage("materialize")
	// materialize compiles the kernel plan once it holds the native plan, which on KeeneticOS names the
	// device each NDM-created tunnel lives on. The options are this capture's: its access-policy marks
	// and the flowtable the capture could resolve.
	kernelOptions, offloadWarning := s.applyKernelOptions(desired, ndmPolicies, host)
	baseline := s.appliedBaseline()
	var previous *executionMaterializationV1
	if baseline != nil && baseline.Materialization.known() {
		previous = &baseline.Materialization
	}
	// A Test whose rollback failed part way is still the baseline (it is what the router has to be moved
	// off), but it is no configuration to go back to: a failure below rolls back to the committed one.
	outstanding := s.liveRollbackFailed()
	if outstanding != nil && previous != nil {
		// What the router carries is then part of each: the native objects to retire are those of both.
		if committed := s.committedRevision(); committed != nil {
			previous = ownershipBaseline(previous, &committed.Materialization, nativeCapture)
		}
	}
	var offCommitted *appliedRevision // the committed revision the off state's hold was taken from
	if fromOff != nil {
		// Nothing of the committed revision but its tunnels and plugins is on the router: the Apply
		// goes from the off state, not from the committed configuration.
		offCommitted = s.committedRevision()
		previous = routingOffBaseline(fromOff, offCommitted, nativeCapture)
	}
	// An Apply that a restart cut short over a Test or the off state, and nothing has undone yet: this one
	// takes its place in the record, so it retires its tunnels too, or nothing ever would.
	offBase := previous // what a failure from the off state goes back to: without the unfinished one's tunnels
	unfinished := s.unfinishedApply()
	if unfinished != nil {
		previous = ownershipBaseline(previous, &unfinished.Materialization, nativeCapture)
	}
	m, warnings, err := materialize(materializeInput{
		desired: desired, host: host, native: withCommittedSlots(nativeCapture, s.committedRevision()),
		previous: previous, kernelOptions: kernelOptions,
		ndmPolicies: ndmPolicies, listNames: s.listNames(desired.Config, &desired.Profile),
	})
	if err != nil {
		stage, detail, remedy := materializeFailure(err)
		return nil, &applyError{Status: http.StatusBadRequest, Code: applyCodeInvalidConfig, Stage: stage,
			Message: "the configuration cannot be materialized on this router", Detail: detail, Remedy: remedy}
	}
	// The fast DNS plane carries names itself; what it cannot express Review refuses outright.
	if warn := fastModeDomainWarning(&desired.Profile, desiredRoutingMode(desired.Config),
		keeneticKernelCarriesDomains(nativeCapture)); warn != "" && (kernelOptions == nil || !kernelOptions.FastDNS) {
		warnings = append(warnings, warn)
	}
	if offloadWarning != "" {
		warnings = append(warnings, offloadWarning)
	}
	ops := s.productionExecOps()
	if m.Core.Action == ExecutionEnsurePresent && ops.checkCore != nil {
		s.setStage("check")
		if err := ops.checkCore(ctx, m.Core); err != nil {
			refusal := coreCheckRefusal(err)
			if name := coreRefusedName(err.Error(), m.Core.Config, &desired.Profile); name != "" && refusal.Code == applyCodeInvalidConfig {
				refusal.Message = fmt.Sprintf("sing-box cannot use the connection %q", name)
				refusal.Remedy = "Switch that connection off or correct its settings, then apply again; the running configuration was not touched."
			}
			return nil, refusal
		}
	}

	// From here on the router may change, and the run no longer belongs to the request that started
	// it. The request context ends when the client goes away, and an Apply routinely takes its own
	// client away: it reloads the core or re-creates the tunnel a remote operator's session rides on.
	// Rolled back whenever cancelled between steps, that change could never be applied remotely, and
	// a Test would never get to arm the window that exists for exactly this. The panel already
	// follows GET /api/apply/status after a lost answer. Up to here cancelling was free; from here the
	// run finishes (or fails and rolls back) on its own bound, like the routing switch.
	if err := context.Cause(ctx); err != nil {
		rolledBack := true // nothing was touched
		return nil, &applyError{Status: http.StatusServiceUnavailable, Code: applyCodeBusy, Stage: "check",
			Message: "the request ended before anything was changed", Detail: err.Error(),
			Remedy: "Apply again.", RolledBack: &rolledBack}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyDetachedTimeout)
	defer cancel()
	// Mark the record so a crash converges to the committed state on the next start.
	var inFlight *appliedRevision
	if !demo {
		inFlight = &appliedRevision{Rev: desired.DesiredRev, At: time.Now().Unix(), BootID: s.bootID(),
			Desired: &appliedDesired{Profile: desired.Profile, Config: desired.Config}, Materialization: m}
	}
	s.setInFlightTarget(req.Save, desired.DesiredRev, inFlight)
	// Only this forward run refuses a changed WayHop-created interface; the rollback below gets the
	// plain ctx and leaves such an interface as it is (withStrictNativePrepare).
	res, execErr := executeMaterialization(withStrictNativePrepare(ctx), ops, &m, previous, s.setStage)
	if fromOff != nil && execErr == nil && len(fromOff.DNSChain) > 0 {
		// The DNS page's chain last, as switching on writes it: a row may name WayHop's own resolver,
		// which only the configuration just executed runs.
		s.setStage("dns_chain")
		if err := s.restoreDNSChainFor(ctx, fromOff.DNSChain, &appliedRevision{Rev: desired.DesiredRev,
			Desired: &appliedDesired{Profile: desired.Profile, Config: desired.Config}, Materialization: m}); err != nil {
			s.stopNativeResolver() // started for the chain's trial; routing stays off
			return nil, s.failApplyFromOff(ctx, ops, fromOff, offBase, &m, desired.DesiredRev, true, "dns_chain", err)
		}
	}
	if fromOff != nil && execErr == nil && fromOff.DNSForward != nil {
		// OpenWrt dnsmasq's forward to WayHop's resolver, set aside while routing was off: back once the
		// configuration that answers on its port runs.
		s.setStage("dns_forward")
		if err := s.restoreDNSForwardFor(ctx, fromOff.DNSForward, &appliedRevision{Rev: desired.DesiredRev,
			Desired: &appliedDesired{Profile: desired.Profile, Config: desired.Config}, Materialization: m}); err != nil {
			s.stopNativeResolver() // started for the forward; routing stays off
			return nil, s.failApplyFromOff(ctx, ops, fromOff, offBase, &m, desired.DesiredRev, true, "dns_forward", err)
		}
	}
	if execErr != nil && fromOff != nil {
		return nil, s.failApplyFromOff(ctx, ops, fromOff, offBase, &m, desired.DesiredRev, res.Mutated, "execute", execErr)
	}
	if execErr != nil {
		rolledBack := false
		if res.Mutated {
			s.setStage("rollback")
			target := baseline
			if outstanding != nil {
				// Rolling back to the Test put back the configuration whose own rollback was under way
				// (the one that had broken connectivity), reported it as "the previous configuration was
				// restored", and left the mark on it: the reconcile loop then kept the committed plane
				// under that Test's core and interfaces.
				target = s.rollbackBase()
			}
			plane, rbErr := s.rollbackTo(ctx, ops, target, &m)
			if rbErr == nil && outstanding != nil {
				// That rollback undid this Apply only: its kernel retire list, its connection flush and its
				// native reconcile are computed from m. The Test whose rollback was outstanding has its own:
				// after an Apply that failed before its kernel step, the Test's ip rules stayed, the flush
				// was skipped when m's plan equalled the committed one, the native interfaces only the Test
				// had stayed, and recordRollback below dropped the Test, so nothing would ever retire them.
				// The same rollback from the Test finishes that; over the committed configuration just
				// restored it changes only what the Test left.
				under := []*executionMaterializationV1{&baseline.Materialization}
				if unfinished != nil {
					under = append([]*executionMaterializationV1{&unfinished.Materialization}, under...)
				}
				for _, left := range under {
					if plane, rbErr = s.rollbackTo(ctx, ops, target, left); rbErr != nil {
						if plane == rollbackPlaneTested {
							// Stopped before its kernel step: the plane is the committed one the first run installed.
							plane = rollbackPlaneCommitted
						}
						break
					}
				}
			}
			if rbErr != nil {
				log.Printf("apply: rollback after a failed apply: %v", rbErr)
				// A rollback that stopped before its kernel step leaves the plane this Apply's own
				// execution left: unchanged unless that reached its kernel step.
				forwardPlane := kernelPlaneAfter(res, execErr)
				switch {
				case outstanding != nil:
					// Still outstanding, now over this Apply's leftovers too; a plane this Apply changed
					// is neither revision's.
					if plane == rollbackPlaneTested && forwardPlane != rollbackPlaneTested {
						plane = rollbackPlaneUnknown
					}
					s.noteRollbackFailed(baseline, plane, rbErr)
				case baseline != nil && sameRevision(baseline, s.liveRevision()):
					// The Test this Apply ran over could not be put back: it no longer runs as tested, and
					// Keep must not save it. Its plane is as tested when the rollback restored
					// it, or when neither run got to the kernel step.
					if plane == rollbackPlaneCommitted || (plane == rollbackPlaneTested && forwardPlane == rollbackPlaneTested) {
						plane = rollbackPlaneTested
					} else {
						plane = rollbackPlaneUnknown
					}
					s.noteRollbackFailed(baseline, plane, rbErr)
				default:
					// The record named the committed configuration as running over this Apply's leftovers:
					// Roll back answered that it was, and the reconcile loop put the committed plane back
					// under this Apply's core. This Apply becomes the live state with its rollback
					// outstanding, which Roll back undoes and Keep refuses. Its own plane is in when it
					// reached its kernel step; the committed one is when neither run did.
					if plane == rollbackPlaneTested {
						switch forwardPlane {
						case rollbackPlaneTested:
							plane = rollbackPlaneCommitted
						case rollbackPlaneUnknown:
							plane = rollbackPlaneUnknown
						}
					}
					s.noteLiveRollbackOutstanding(&appliedRevision{
						Rev: desired.DesiredRev, At: time.Now().Unix(),
						Desired:         &appliedDesired{Profile: desired.Profile, Config: desired.Config},
						Materialization: m,
					}, plane, rbErr)
				}
			} else {
				rolledBack = true
				if outstanding != nil {
					// The committed configuration is back: that also finished the rollback the record was
					// waiting on, so the Test and its mark go, and so does a window still held open for
					// it (it would close announcing a failed rollback for a router running the committed
					// configuration).
					s.recordRollback()
					if s.failsafe != nil {
						s.failsafe.MarkRolledBack()
					}
				}
			}
		}
		var left *appliedRevision
		if !rolledBack && unfinished != nil && s.liveRevision() == baseline {
			// Still over that Test: this Apply's leftovers where it got to the router, the earlier one's where
			// it did not (a refusal that changed nothing must not forget what is there).
			if left = unfinished; res.Mutated {
				left = inFlight
			}
		}
		s.recordFailureLeaving(desired.DesiredRev, execErr, left)
		var stepErr *applyExecError
		stage := "execute"
		detail := execErr.Error()
		if errors.As(execErr, &stepErr) {
			stage, detail = stepErr.Step, stepErr.Err.Error()
		}
		msg := "the " + stageLabel(stage) + " could not be applied"
		if rolledBack && outstanding != nil {
			msg += "; the committed configuration was restored, which also completes the earlier rollback that had failed"
		} else if rolledBack {
			msg += "; the previous configuration was restored"
		} else if res.Mutated {
			msg += "; the previous configuration could NOT be fully restored"
		}
		return nil, &applyError{Status: http.StatusInternalServerError, Code: applyCodeApplyFailed, Stage: stage,
			Message: msg, Detail: outputTail(detail, 2048), RolledBack: &rolledBack,
			Remedy: "Read the detail, fix the cause and apply again."}
	}
	problems := res.Problems
	if problems == nil {
		problems = []map[string]any{}
	}
	if m.Kernel.Action == ExecutionEnsurePresent {
		s.markKernelPlane(kernelPlanePresent)
	} else {
		s.markKernelPlane(kernelPlaneUnknown)
	}
	// The plane restores each flow's saved mark first, so a flow the change moved would keep its old
	// exit - or none - until it ended (competitor gap 5). Before recordApplied: the baseline is still
	// the previous plan here.
	var prev *pbr.Plan
	// The plan the live flows' marks came from: the plane the router ran, which after a failed rollback
	// is the committed one while the record's Live is still the tested plan (diffing that against itself
	// flushed nothing). From the off state there was none.
	if base := s.runningBaseline(); base != nil && fromOff == nil {
		prev = base.Materialization.kernelPlan()
	}
	s.flushStaleFlows(prev, m.kernelPlan())

	rev := &appliedRevision{
		Rev: desired.DesiredRev, At: time.Now().Unix(),
		Desired:         &appliedDesired{Profile: desired.Profile, Config: desired.Config},
		Materialization: m,
	}
	saved := req.Save
	if req.Save {
		s.setStage(stepNativePersist)
		if m.Native != nil && !demo && ops.persistNative != nil {
			if err := ops.persistNative(ctx, m.Native.Delta.Reconcile); err != nil {
				// The configuration runs but is not saved: keep it as an unsaved window rather than
				// pretending it is committed, and say why.
				log.Printf("apply: native persist failed, keeping the configuration as an unsaved window: %v", err)
				problems = append(problems, map[string]any{"id": "native_persist", "engine": "native",
					"reason": "the router-native configuration could not be saved: " + err.Error() + " — use Keep to retry"})
				saved = false
			}
		}
	}
	if saved {
		if err := s.recordAppliedFrom(true, rev, fromOff); err != nil {
			// It runs, and nothing is wrong with it, so no window rolls it back. But a restart returns to
			// the configuration on flash, and "saved" would hide that.
			problems = append(problems, map[string]any{"id": "record_persist", "engine": "wayhop",
				"reason": "the configuration runs but could not be saved, so a restart returns to the previous one: " + err.Error() +
					" — free space in the router's storage and apply again"})
			saved = false
		}
		if s.failsafe != nil {
			s.failsafe.Confirm()
		}
	} else {
		// A failed write is in /api/state, and a restart ends a test either way.
		_ = s.recordAppliedFrom(false, rev, fromOff)
		s.armFailSafe(rev)
	}
	if fromOff != nil {
		s.releaseKillSwitchOffHold(ctx, fromOff, offCommitted)
		log.Printf("routing: switched on by an Apply of the saved configuration %s (saved: %v)", desired.DesiredRev, saved)
		s.alert("WayHop: routing was switched back on by applying the saved configuration.")
	}

	result := &applyResult{
		Applied: true, OK: len(problems) == 0, Saved: saved, Rev: desired.DesiredRev,
		DurationMS: time.Since(started).Milliseconds(),
		Summary:    summarize(&m, res),
		Problems:   problems, Warnings: warnings,
	}
	if warnings == nil {
		result.Warnings = []string{}
	}
	if s.failsafe != nil {
		result.Failsafe = s.failsafe.Status()
	}
	return result, nil
}

// applyKernelOptions is the kernel plane's compile options for desired, from this capture's
// access-policy marks and host: nil when the routing mode has no kernel plane. The core guard
// materializes its core-free form with the same options (coreguard.go).
func (s *Server) applyKernelOptions(desired DesiredSnapshot, ndmPolicies map[string]uint32, host ExecutionHostFactsV1) (*pbr.Options, string) {
	mode := desiredRoutingMode(desired.Config)
	if mode != "hybrid" && mode != "fast" {
		return nil, ""
	}
	options := s.pbrCompileOptions(desired.Config)
	options.NDMPolicies = ndmPolicies
	// A urltest group's table is seeded with the member the elector holds it on, not the first
	// one: a table this Apply re-seeds keeps its exit instead of flipping there and back.
	options.ElectedMembers = s.electedPins(&desired.Profile)
	options, offloadWarning := kernelOffloadForHost(options, host.Host)
	return &options, offloadWarning
}

// applyNDMPolicies is the access policies by name → mark an Apply compiles its planes with: the
// native capture's on a router, the demo's synthetic set in demo, none anywhere else.
func applyNDMPolicies(cfg config.Config, capture *executionNativeCaptureV1) map[string]uint32 {
	if cfg.Demo {
		return keenetic.PolicyMarks(demoNDMPolicies)
	}
	if capture == nil {
		return nil
	}
	return capture.NDMPolicies
}

// captureForApply is the ONE host capture of an Apply: host facts (platform, core identity, kernel
// tools, external interfaces) and the native (UCI/NDM) state. Demo synthesizes both.
func (s *Server) captureForApply(ctx context.Context, desired DesiredSnapshot) (ExecutionHostFactsV1, *executionNativeCaptureV1, error) {
	if desired.Config.Demo {
		host, err := s.captureHostSnapshot(ctx, desired)
		if err != nil {
			return ExecutionHostFactsV1{}, nil, fmt.Errorf("host snapshot: %w", err)
		}
		facts := ExecutionHostFactsV1{Host: host, ExternalBindings: []ExecutionExternalBindingV1{}}
		for _, e := range desired.Profile.Endpoints {
			if !e.Enabled || e.Engine != model.EngineExternal {
				continue
			}
			iface, _ := e.Params["interface"].(string)
			facts.ExternalBindings = append(facts.ExternalBindings, ExecutionExternalBindingV1{
				EndpointID: e.ID, Interface: iface, IfIndex: 1, AdminUp: true, Ready: true,
			})
		}
		return facts, nil, nil
	}
	host, err := s.captureExecutionHostFacts(ctx, desired)
	if err != nil {
		return ExecutionHostFactsV1{}, nil, err
	}
	switch platform.Platform(host.Host.Platform) {
	case platform.OpenWrt, platform.Keenetic:
		capture, err := s.captureExecutionNative(ctx, desired, host)
		if err != nil {
			return ExecutionHostFactsV1{}, nil, fmt.Errorf("router-native state (UCI/NDM) could not be read: %w", err)
		}
		return host, &capture, nil
	}
	return host, nil, nil
}

// nativeLeftoverError is a rollback whose only failure is the removal of the failed target's
// router-native tunnels, routes and ladder: everything else is back to the baseline.
type nativeLeftoverError struct{ err error }

func (e *nativeLeftoverError) Error() string {
	return "the router-native tunnels being rolled back could not be removed: " + e.err.Error()
}

func (e *nativeLeftoverError) Unwrap() error { return e.err }

// onlyNativeLeftover reports whether every failure in err is a nativeLeftoverError.
func onlyNativeLeftover(err error) bool {
	var leftover *nativeLeftoverError
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range joined.Unwrap() {
			if !errors.As(e, &leftover) {
				return false
			}
		}
		return len(joined.Unwrap()) != 0
	}
	return errors.As(err, &leftover)
}

// rollbackTo re-executes the baseline materialization over the failed/tested one, or tears
// everything WayHop installed down when there is no baseline. On failure plane says how far it got
// with the kernel plane (rollbackPlane*), which a caller that marks the rollback outstanding records
// with it; an error onlyNativeLeftover accepts means the baseline is back and only the failed
// target's router-native objects are left. Caller holds applyMu.
func (s *Server) rollbackTo(ctx context.Context, ops applyExecOps, base *appliedRevision, failed *executionMaterializationV1) (plane string, err error) {
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	if base == nil || !base.Materialization.known() {
		hold := s.lostRecordHold(ops, failed)
		if hold != nil {
			ops.kernelTeardown = hold.teardown
		}
		err = teardownMaterialization(rbCtx, ops, failed)
		if hold != nil {
			if holdErr := hold.install(rbCtx); holdErr != nil {
				err = errors.Join(err, fmt.Errorf("keep the kill-switched lists blocked: %w", holdErr))
			}
		}
		s.markKernelPlane(kernelPlaneUnknown)
		if err == nil {
			s.saveRolledBackNative(rbCtx, ops, nil, failed.nativeTarget())
		}
		if err == nil || onlyNativeLeftover(err) {
			s.flushStaleFlows(failed.kernelPlan(), nil)
			return rollbackPlaneCommitted, err
		}
		// The teardown goes on to every plane whatever failed before it, so the Test's plane is not as
		// tested whichever step failed; with no committed revision nothing is put back either way.
		return rollbackPlaneUnknown, err
	}
	target, abortErr := s.rollbackMaterialization(rbCtx, ops, &base.Materialization, failed)
	res, err := executeMaterialization(rbCtx, ops, target, failed, s.setStage)
	if err != nil {
		return kernelPlaneAfter(res, err), err
	}
	if target.Kernel.Action == ExecutionEnsurePresent {
		s.markKernelPlane(kernelPlanePresent)
	}
	// Flows the rolled-back plan marked would keep its marks - renumbered, or for an exit the
	// baseline does not have - until they end; a UDP flow with keepalives never does.
	s.flushStaleFlows(failed.kernelPlan(), target.kernelPlan())
	if abortErr != nil {
		// The baseline runs again, but the failed target's tunnels, routes and ladder are still on the
		// router. Reporting success made the record forget them and the API say rolled_back;
		// as a failure the record keeps what is left to undo, and Roll back retries the abort.
		return rollbackPlaneCommitted, abortErr
	}
	s.saveRolledBackNative(rbCtx, ops, base.Materialization.nativeTarget(), failed.nativeTarget())
	return rollbackPlaneCommitted, nil
}

// saveRolledBackNative saves KeeneticOS's configuration once a rollback has put its tunnels and routes
// back. A Test is never saved by WayHop, but any change made in the KeeneticOS web interface while it
// runs saves it, and so does an Apply & Save cut short between the router's save and the record's write.
// Left there, the next reboot starts with the tunnels that were rolled back: nothing records them, so
// nothing removes them, and one that holds the committed tunnel's address keeps boot from restoring the
// VPN at all. base is nil when nothing router-native is left. A save that fails is logged only: the
// rollback itself worked.
func (s *Server) saveRolledBackNative(ctx context.Context, ops applyExecOps, base, failed *nativeplan.Plan) {
	if ops.persistNative == nil || failed == nil || failed.Platform != platform.Keenetic || failed.Keenetic == nil {
		return
	}
	if base == nil {
		base = &nativeplan.Plan{Platform: platform.Keenetic, Keenetic: &keenetic.Plan{RunningConfigRev: failed.Keenetic.RunningConfigRev}}
	}
	if base.Keenetic == nil || slices.Equal(base.Keenetic.Commands(), failed.Keenetic.Commands()) {
		return // the Test changed nothing the router would have saved
	}
	delta, err := nativeplan.Reconcile(failed, base, s.capabilitySet(ctx, false), "", "")
	if err == nil {
		err = ops.persistNative(ctx, *delta)
	}
	if err != nil {
		log.Printf("apply: rollback: the router's configuration could not be saved: %v; if it was saved during the test, a reboot brings back the tunnels that were rolled back", err)
	}
}

// rollbackLiveLocked is rollbackTo from live to the configuration under it, after undoing an Apply that
// was cut short over live (cutApply). Caller holds applyMu.
func (s *Server) rollbackLiveLocked(ctx context.Context, live *appliedRevision) (string, error) {
	ops := s.productionExecOps()
	if cut := s.cutApply(); cut != nil {
		if plane, err := s.rollbackTo(ctx, ops, s.rollbackBase(), &cut.Materialization); err != nil {
			return plane, err
		}
	}
	return s.rollbackTo(ctx, ops, s.rollbackBase(), &live.Materialization)
}

// rollbackMaterialization prepares the baseline for re-execution over failed: the kernel retire is
// recomputed against what failed installed, and the native delta is reconciled from failed's target
// to the baseline's (so the interfaces the failed apply created are removed and the baseline's are
// kept). When that reconciliation is impossible the failed native target is aborted first and the
// baseline is re-applied additively; an abort that fails is returned, for rollbackTo to report once the
// baseline is back.
func (s *Server) rollbackMaterialization(ctx context.Context, ops applyExecOps, base, failed *executionMaterializationV1) (*executionMaterializationV1, error) {
	var abortErr error
	target := *base
	target.Kernel = base.Kernel
	bindKernelRetire(&target.Kernel, failed)
	failedNative := failed.nativeTarget()
	baseNative := base.nativeTarget()
	switch {
	case failedNative == nil:
		// Nothing native to undo; the baseline's own removals were already applied when it went in.
		if target.Native != nil {
			native := *target.Native
			native.Delta.Reconcile.KeeneticTeardown = nil
			native.Delta.Reconcile.OpenWrtRemovals = nil
			target.Native = &native
		}
	case baseNative == nil:
		if ops.abortNative != nil {
			if err := ops.abortNative(ctx, *failedNative); err != nil {
				log.Printf("apply: rollback: native abort of the failed target: %v", err)
				abortErr = &nativeLeftoverError{err}
			}
		}
	default:
		networkUCI, firewallUCI := "", ""
		if baseNative.Platform == platform.OpenWrt {
			read := readUCI
			if s.uciReader != nil {
				read = s.uciReader
			}
			if n, f, err := read(); err == nil {
				networkUCI, firewallUCI = n, f
			}
		}
		from := failedNative
		if baseNative.Platform == platform.OpenWrt {
			from = withBaselineOwnership(failedNative, baseNative)
		}
		delta, err := nativeplan.Reconcile(from, baseNative, s.capabilitySet(ctx, false), networkUCI, firewallUCI)
		if err != nil {
			log.Printf("apply: rollback: native reconcile from the failed target: %v — aborting it and re-applying the baseline additively", err)
			if ops.abortNative != nil {
				if err := ops.abortNative(ctx, *openWrtOnlyIn(failedNative, baseNative)); err != nil {
					log.Printf("apply: rollback: native abort of the failed target: %v", err)
					abortErr = &nativeLeftoverError{err}
				}
			}
			native := *target.Native
			native.Delta.Reconcile.KeeneticTeardown = nil
			native.Delta.Reconcile.OpenWrtRemovals = nil
			target.Native = &native
			break
		}
		if baseNative.Platform == platform.OpenWrt {
			wrote := []*nativeplan.Plan{failedNative}
			// An Apply cut short over a Test leaves some interfaces as it wrote them and the rest as the
			// Test did.
			if cut := s.cutApply(); cut != nil {
				wrote = append(wrote, cut.Materialization.nativeTarget(), s.liveRevision().Materialization.nativeTarget())
			}
			if over := s.startedOver(); over != nil {
				wrote = append(wrote, over.Materialization.nativeTarget())
			}
			delta.Target = rebaseOpenWrtRollback(baseNative, wrote, networkUCI, firewallUCI)
		}
		target.Native = &executionNativeMaterializationV1{Delta: executionNativeDeltaV1{
			SchemaVersion: executionNativeDeltaSchemaV1, Reconcile: *delta,
		}, AWGKernel: cloneAWGKernelCapture(base.Native.AWGKernel)}
	}
	return &target, abortErr
}

// openWrtOnlyIn is failed without the OpenWrt tunnels and device bindings base has too: those the baseline
// re-applied next keeps, and a tunnel taken down before it would only come back if its plan had created it.
// KeeneticOS's plans are returned as they are: its abort and additive re-apply put a shared tunnel back.
func openWrtOnlyIn(failed, base *nativeplan.Plan) *nativeplan.Plan {
	if failed.Platform != platform.OpenWrt {
		return failed
	}
	kept := map[string]bool{}
	for _, d := range base.Decisions {
		kept[d.Interface] = d.Interface != ""
	}
	out := *failed
	out.Decisions = slices.DeleteFunc(slices.Clone(failed.Decisions), func(d nativeplan.EndpointDecision) bool { return kept[d.Interface] })
	out.OpenWrt = slices.DeleteFunc(slices.Clone(failed.OpenWrt), func(p netvpn.Plan) bool { return kept[p.Iface] })
	out.OpenWrtBindings = slices.DeleteFunc(slices.Clone(failed.OpenWrtBindings), func(b netvpn.DeviceBinding) bool { return kept[b.Device] })
	return &out
}

// withBaselineOwnership is failed with the baseline's own tunnels it no longer has. The reconcile takes
// ownership from the plan it starts from, so a Test that deleted a tunnel had "no ownership" of what the
// rollback puts back: it was refused, and the fallback neither restored the tunnel nor removed one the
// Test had added. The baseline is the record of what WayHop owned; nothing extra is removed, because
// everything added here is in the target. failed is never modified.
func withBaselineOwnership(failed, base *nativeplan.Plan) *nativeplan.Plan {
	out := *failed
	out.Decisions = slices.Clone(failed.Decisions)
	for _, d := range base.Decisions {
		if d.Interface != "" && !slices.ContainsFunc(failed.Decisions, func(f nativeplan.EndpointDecision) bool {
			return f.Interface != "" && (f.Interface == d.Interface || f.EndpointID == d.EndpointID)
		}) {
			out.Decisions = append(out.Decisions, d)
		}
	}
	return &out
}

// rebaseOpenWrtRollback rebuilds the baseline's write plan for each interface the failed apply left
// modified, against the UCI as it is now. A recorded plan's Expected is the interface as it was when
// the BASELINE was built — before the baseline itself, then the failed apply, changed it — so its
// preflight refused ("the configuration changed after this plan was built") and the rollback of a
// Test that edited an endpoint failed at native prepare, before the core step: rollback_failed in the
// window, and after a reboot mid-window no sing-box at all. The rebuild happens only when the
// interface is exactly what one of wrote's plans wrote, or is gone because one of them has no such
// interface (a Test that deleted the tunnel): anything else is someone else's edit, and the recorded
// plan's refusal stands. base is never modified.
func rebaseOpenWrtRollback(base *nativeplan.Plan, wrote []*nativeplan.Plan, networkUCI, firewallUCI string) *nativeplan.Plan {
	if networkUCI == "" {
		return base
	}
	current := netvpn.ParseUCIShow(networkUCI)
	ours := func(iface string) bool {
		now, exists := current[iface]
		for _, written := range wrote {
			if written == nil || written == base {
				continue
			}
			i := slices.IndexFunc(written.OpenWrt, func(p netvpn.Plan) bool { return p.Iface == iface })
			if exists == (i >= 0) && (!exists || len(netvpn.DiffInterface(written.OpenWrt[i].Intended, now)) == 0) {
				return true
			}
		}
		return false
	}
	var out *nativeplan.Plan
	for i, plan := range base.OpenWrt {
		if len(plan.PreflightAgainst(networkUCI)) == 0 || !ours(plan.Iface) {
			continue
		}
		// The handler set is the one the baseline plan was resolved for: Intended carries the
		// resolved protocol, and the router ran it before the failed apply replaced it.
		rebuilt, err := netvpn.BuildPlanFor(plan.Intended, netvpn.RouterProtos{string(plan.Intended.Proto): true},
			plan.Zone, networkUCI, firewallUCI)
		if err != nil {
			log.Printf("apply: rollback: %s cannot be rebuilt against the current configuration: %v", plan.Iface, err)
			continue
		}
		if out == nil {
			clone := *base
			clone.OpenWrt = append([]netvpn.Plan(nil), base.OpenWrt...)
			out = &clone
		}
		out.OpenWrt[i] = rebuilt
	}
	if out == nil {
		return base
	}
	return out
}

// summarize describes the applied planes for the response.
func summarize(m *executionMaterializationV1, res applyExecResult) applySummary {
	out := applySummary{Core: "not used", Kernel: "not installed", Native: "not used", Plugins: "none"}
	switch m.Core.Action {
	case ExecutionEnsurePresent:
		out.Core = "running"
	case ExecutionDemoNoop:
		out.Core = "demo"
	}
	switch m.Kernel.Action {
	case ExecutionEnsurePresent:
		out.Kernel = "installed"
		if m.Kernel.Plan != nil {
			out.Kernel = fmt.Sprintf("installed (%d zones)", len(m.Kernel.Plan.Zones))
		}
	case ExecutionDemoNoop:
		out.Kernel = "demo"
	}
	if target := m.nativeTarget(); target != nil {
		n := 0
		for _, d := range target.Decisions {
			if d.Interface != "" {
				n++
			}
		}
		out.Native = fmt.Sprintf("%s: %d interface(s)", target.Platform, n)
	}
	if specs := m.pluginSpecs(); len(specs) != 0 {
		running := len(specs) - len(res.Problems)
		if running < 0 {
			running = 0
		}
		out.Plugins = fmt.Sprintf("%d of %d running", running, len(specs))
	} else if m.PluginAction == ExecutionDemoNoop {
		out.Plugins = "demo"
	}
	return out
}

func findingTitles(findings []Finding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		title := f.Title
		if len(f.Items) == 1 {
			title += " (" + f.Items[0] + ")"
		} else if len(f.Items) > 1 {
			title += fmt.Sprintf(" (%d affected)", f.Count)
		}
		out = append(out, title)
	}
	return out
}

func stageLabel(stage string) string {
	switch stage {
	case stepNativePrepare, stepNativeCommit, stepNativePersist:
		return "router-native tunnels"
	case stepPlugins, stepPluginsRetire:
		return "engine plugins"
	case stepCore:
		return "sing-box core"
	case stepKernel:
		return "kernel routing plane"
	case stepPostcheck:
		return "post-apply verification"
	default:
		return stage
	}
}

// outputTail keeps the last max bytes of a tool output, on a line boundary where possible.
func outputTail(text string, max int) string {
	text = strings.TrimSpace(text)
	if len(text) <= max {
		return text
	}
	cut := text[len(text)-max:]
	if i := strings.IndexByte(cut, '\n'); i >= 0 && i < len(cut)-1 {
		cut = cut[i+1:]
	}
	return "…" + cut
}

// --- status / confirm / rollback --------------------------------------------------------------

// handleApplyStatus (GET /api/apply/status): the fail-safe window plus the running Apply's stage.
func (s *Server) handleApplyStatus(w http.ResponseWriter, _ *http.Request) {
	st := failsafe.Status{Phase: "idle"}
	if s.failsafe != nil {
		st = s.failsafe.Status()
	}
	// Keep is refused while a rollback is outstanding (applyConfirm), so the panel must not offer it:
	// the banner would show "Keep & Save" over a Test that no longer runs as tested.
	rbErr, rbFailed := "", false
	if m := s.liveRollbackFailed(); m != nil {
		rbErr, rbFailed = m.Error, true
	}
	live := s.liveRevision()
	writeJSONNoStore(w, http.StatusOK, map[string]any{
		"rollback_failed": rbFailed,
		"rollback_error":  rbErr,
		"pending":         st.Pending,
		"phase":           st.Phase,
		"seconds_left":    st.SecondsLeft,
		"last_check_ok":   st.LastCheckOk,
		"last_check_at":   st.LastCheckAt,
		"last_error":      st.LastError,
		// Why the last window rolled back (failsafe.Reason*: "timeout" when its keep window ended
		// without Keep), the window's identity for announcing that once, and the Extend step.
		"reason":         st.Reason,
		"armed_at":       st.ArmedAt,
		"window_seconds": st.WindowSeconds,
		"extendable":     st.Extendable,
		"in_progress":    s.applyInProgress.Load(),
		"stage":          s.currentStage(),
		"window_open":    live != nil,
		// The test Apply this window is about, to name in Keep and Roll back ({"window": ...}).
		"window": applyWindow(live),
	})
}

// applyDecisionWindow reads the optional {"window": "..."} of a Keep or Roll back: the test Apply the
// caller was shown, as /api/apply/status names it. An empty or absent body names none, which decides
// whatever runs unsaved (the panel's banner posts {}).
func applyDecisionWindow(r *http.Request) (string, error) {
	var body struct {
		Window string `json:"window"`
	}
	if r.Body == nil {
		return "", nil
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return body.Window, nil
}

// handleApplyConfirm (POST /api/apply/confirm) keeps a live (Test) configuration: the native state
// is persisted, the live record becomes committed and the fail-safe window closes.
func (s *Server) handleApplyConfirm(w http.ResponseWriter, r *http.Request) {
	window, err := applyDecisionWindow(r)
	if err != nil {
		writeJSONNoStore(w, http.StatusBadRequest, map[string]any{"code": applyCodeInvalidRequest, "error": "invalid JSON body"})
		return
	}
	code, resp := s.applyConfirm(r.Context(), window)
	writeJSONNoStore(w, code, resp)
}

// windowChanged is the refusal of a Keep or Roll back whose test Apply a newer one replaced.
func windowChanged() (int, map[string]any) {
	return http.StatusConflict, map[string]any{"code": applyCodeWindowChanged,
		"error": "a newer test Apply replaced the one this decision was for, so nothing was changed"}
}

// applyConfirm is Keep, for the panel and the Telegram bot alike: it answers with the HTTP status and
// body the panel expects. window, when not empty, names the test Apply the caller was asked about
// (applyWindow); a different one running unsaved is refused with WINDOW_CHANGED.
func (s *Server) applyConfirm(ctx context.Context, window string) (int, map[string]any) {
	s.applyMu.Lock()
	live := s.liveRevision()
	if live == nil {
		s.applyMu.Unlock()
		return http.StatusConflict, map[string]any{"code": "NO_WINDOW",
			"error": "there is no unsaved configuration to keep"}
	}
	// Compared under applyMu, which a Test Apply holds for its whole run. The bot's own check reads the
	// window before taking the lock: a Keep pressed on Test A's message while Test B ran from the panel
	// passed it (B was not recorded yet), waited here for B to finish and then committed B, untested
	// and never asked about.
	if window != "" && applyWindow(live) != window {
		s.applyMu.Unlock()
		return windowChanged()
	}
	if failed := s.liveRollbackFailed(); failed != nil {
		s.applyMu.Unlock()
		// The rollback got part way: the router runs neither the Test as tested nor the committed
		// configuration. Keeping it recorded a configuration that was not running as committed, and
		// during boot's retry wait it also made the retry skip, so nothing ever converged it (after an
		// OpenWrt reboot sing-box never started). Finishing the rollback, or applying again, is the
		// way out; both are open.
		return http.StatusConflict, map[string]any{"code": applyCodeRollbackOutstanding,
			"error":  "the rollback of this test configuration failed part way, so it no longer runs as tested and cannot be kept: roll back again to finish, or apply the configuration again",
			"detail": failed.Error}
	}
	ops := s.productionExecOps()
	if live.Materialization.Native != nil && !s.config().Demo && ops.persistNative != nil {
		if err := ops.persistNative(ctx, live.Materialization.Native.Delta.Reconcile); err != nil {
			s.applyMu.Unlock()
			// The window stays armed: the configuration runs and the user can retry.
			log.Printf("apply/confirm: native persist failed, keeping the window armed: %v", err)
			return http.StatusInternalServerError, map[string]any{"code": applyCodeApplyFailed,
				"stage": stepNativePersist, "error": "the router-native configuration could not be saved", "detail": err.Error()}
		}
	}
	if err := s.recordCommit(); err != nil {
		s.applyMu.Unlock()
		// The window stays armed, as for the native half above.
		log.Printf("apply/confirm: the record could not be written, keeping the window armed: %v", err)
		return http.StatusInternalServerError, map[string]any{"code": applyCodeApplyFailed, "stage": "record",
			"error":  "the configuration could not be saved, so it is still a test: free space in the router's storage and press Keep again",
			"detail": err.Error()}
	}
	s.applyMu.Unlock()
	// failsafe.Confirm must NOT run under applyMu: the rollback closure takes applyMu.
	if s.failsafe != nil {
		s.failsafe.Confirm()
	}
	resp := map[string]any{"committed": true}
	if s.failsafe != nil {
		resp["failsafe"] = s.failsafe.Status()
	}
	return http.StatusOK, resp
}

// handleApplyExtend (POST /api/apply/extend) pushes the end of the running Test's keep window out by
// one window (failsafe.Extend: from now once the end has passed, at most MaxWindowFactor windows
// ahead). {"window": ...} names the Test the caller was shown, as for Keep and Roll back. Without a
// window to extend, or once its rollback has begun, it answers 409 and changes nothing: the rollback
// a timeout decided is not undone by a late press.
func (s *Server) handleApplyExtend(w http.ResponseWriter, r *http.Request) {
	window, err := applyDecisionWindow(r)
	if err != nil {
		writeJSONNoStore(w, http.StatusBadRequest, map[string]any{"code": applyCodeInvalidRequest, "error": "invalid JSON body"})
		return
	}
	code, resp := s.applyExtend(window)
	writeJSONNoStore(w, code, resp)
}

func (s *Server) applyExtend(window string) (int, map[string]any) {
	if s.failsafe == nil {
		return http.StatusConflict, map[string]any{"code": "NO_WINDOW", "error": "there is no test window to extend"}
	}
	// Read under applyMu, which a Test Apply holds while it records its revision and arms its window,
	// so the epoch extended is the window the caller checked.
	s.applyMu.Lock()
	cur, epoch := applyWindow(s.liveRevision()), s.failsafe.Epoch()
	s.applyMu.Unlock()
	if window != "" && cur != window {
		return windowChanged()
	}
	left, err := s.failsafe.Extend(epoch)
	if errors.Is(err, failsafe.ErrSuperseded) {
		return windowChanged()
	}
	if err != nil {
		return http.StatusConflict, map[string]any{"code": "NO_WINDOW", "error": err.Error(), "failsafe": s.failsafe.Status()}
	}
	return http.StatusOK, map[string]any{"extended": true, "seconds_left": left, "failsafe": s.failsafe.Status()}
}

// handleApplyRollback (POST /api/apply/rollback) restores the committed configuration. It works
// whether or not a window is armed: with no live state there is nothing to roll back and it says so.
func (s *Server) handleApplyRollback(w http.ResponseWriter, r *http.Request) {
	window, err := applyDecisionWindow(r)
	if err != nil {
		writeJSONNoStore(w, http.StatusBadRequest, map[string]any{"code": applyCodeInvalidRequest, "error": "invalid JSON body"})
		return
	}
	code, resp := s.applyRollback(r.Context(), window)
	writeJSONNoStore(w, code, resp)
}

// applyRollback is Roll back, for the panel and the Telegram bot alike. window, when not empty, names
// the test Apply the caller was asked about, as for applyConfirm.
func (s *Server) applyRollback(ctx context.Context, window string) (int, map[string]any) {
	if s.failsafe != nil && s.failsafe.Status().Pending {
		rollbackNow := s.failsafe.RollbackNow
		if window != "" {
			// Checked under applyMu, which a Test Apply holds while it records its revision and arms its
			// window: a Roll back pressed on Test A's message while Test B ran waited for B and then rolled
			// back the window it found, B's. The epoch read with it keeps RollbackNowAt to the window
			// checked; the rollback itself takes applyMu, so it runs after the lock is let go.
			s.applyMu.Lock()
			cur, epoch := applyWindow(s.liveRevision()), s.failsafe.Epoch()
			s.applyMu.Unlock()
			if cur != "" && cur != window {
				return windowChanged()
			}
			rollbackNow = func() error { return s.failsafe.RollbackNowAt(epoch) }
		}
		if err := rollbackNow(); err != nil {
			// Pressed while an Apply held the lock, the rollback waits for it. When that Apply failed and its
			// rollback restored the committed configuration, it closed this window as rolled back, which
			// supersedes the press: the answer was "nothing was rolled back" (500) although the router had
			// just been returned to the committed configuration, the outcome the press asked for.
			if st := s.failsafe.Status(); errors.Is(err, failsafe.ErrSuperseded) && !st.Pending &&
				st.Phase == "rolled_back" && s.liveRevision() == nil {
				return http.StatusOK, map[string]any{"rolled_back": true, "failsafe": st,
					"message": "the Apply that was running failed and restored the committed configuration, which also rolled back this test"}
			}
			// A newer Test armed after the check: nothing was rolled back, and its window is not this
			// decision's.
			if cur := applyWindow(s.liveRevision()); window != "" && errors.Is(err, failsafe.ErrSuperseded) && cur != "" && cur != window {
				return windowChanged()
			}
			return http.StatusInternalServerError, map[string]any{"code": applyCodeApplyFailed,
				"rolled_back": false, "error": err.Error(), "failsafe": s.failsafe.Status()}
		}
		return http.StatusOK, map[string]any{"rolled_back": true, "failsafe": s.failsafe.Status()}
	}
	s.applyMu.Lock()
	live := s.liveRevision()
	if live == nil {
		s.applyMu.Unlock()
		resp := map[string]any{"rolled_back": false, "message": "no unsaved configuration to roll back — the committed configuration is running"}
		if s.failsafe != nil {
			resp["failsafe"] = s.failsafe.Status()
		}
		return http.StatusOK, resp
	}
	// After the window passed the Test runs unsaved, and a newer Test can replace it the same way.
	if window != "" && applyWindow(live) != window {
		s.applyMu.Unlock()
		return windowChanged()
	}
	if mark := s.liveSwitchedOnFromOff(live); mark != nil {
		// The Test switched routing on: undoing it switches routing off again.
		err := s.rollbackLiveToOffLocked(ctx, live, mark, routingByRollback)
		s.setStage("")
		s.applyMu.Unlock()
		if err != nil {
			return http.StatusInternalServerError, map[string]any{"code": routingCodeIncomplete,
				"rolled_back": false, "error": err.Error()}
		}
		resp := map[string]any{"rolled_back": true, "routing_off": true,
			"message": "the test switched routing on; undoing it switched routing off again"}
		if s.failsafe != nil {
			resp["failsafe"] = s.failsafe.Status()
		}
		return http.StatusOK, resp
	}
	plane, err := s.rollbackLiveLocked(ctx, live)
	if err == nil {
		// Only a rollback that worked ends the live state: after a failure the record must still name
		// what is left to undo, or the next Roll back finds nothing and says the committed
		// configuration is running.
		s.recordRollback()
	} else {
		s.noteRollbackFailed(live, plane, err)
	}
	s.applyMu.Unlock()
	if err != nil {
		return http.StatusInternalServerError, map[string]any{"code": applyCodeApplyFailed,
			"rolled_back": false, "error": "the committed configuration could not be fully restored", "detail": err.Error()}
	}
	resp := map[string]any{"rolled_back": true}
	if s.failsafe != nil {
		resp["failsafe"] = s.failsafe.Status()
	}
	return http.StatusOK, resp
}
