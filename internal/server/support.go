package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"wayhop/internal/health"
	"wayhop/internal/logring"
	"wayhop/internal/platform"
	"wayhop/internal/version"
	"wayhop/internal/watchdog"
)

// supportBundleSchema is the schema marker of a diagnostics bundle. 2: the router, the core, the review,
// the checks and the last log lines.
const supportBundleSchema = 2

// supportEndpoint is a REDACTED endpoint summary — enough to diagnose a setup (which
// protocols/engines exist, on what port, enabled or not) WITHOUT any secret: no Params
// (private keys / passwords / PSKs) and no server address.
type supportEndpoint struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Engine    string `json:"engine,omitempty"`
	Port      int    `json:"port,omitempty"`
	Enabled   bool   `json:"enabled"`
	HasServer bool   `json:"has_server"`
}

// supportCapability is something this router cannot do, or not yet.
type supportCapability struct {
	ID       string `json:"id" scrub:"-"`
	State    string `json:"state"`
	Detail   string `json:"detail,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// supportFinding is one line of the review before Apply.
type supportFinding struct {
	Code     string   `json:"code" scrub:"-"` // a constant of this build (PlanFinding.Code), never a value
	Severity string   `json:"severity"`
	Blocks   string   `json:"blocks,omitempty"`
	Detail   string   `json:"detail"`
	Items    []string `json:"items,omitempty"`
}

// supportCheck is one row of the full check that did not pass.
type supportCheck struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Detail  string `json:"detail,omitempty"`
	Fix     string `json:"fix,omitempty"`
}

// supportBundle is a SHAREABLE diagnostics snapshot: what the router and the build are, non-secret config
// knobs, a redacted routing summary, what the review and the full check say, per-endpoint health and the
// last log lines. Unlike /api/backup it carries NO secrets — no connection keys/passwords, no server
// addresses, no imported subscription URL, no clash secret — and not the owner's public address nor the
// sites asked for, so a user can attach it to a bug report. Every text in it goes through supportScrub.
type supportBundle struct {
	WayHopSupport int    `json:"wayhop_support"` // schema marker
	Made          string `json:"made" scrub:"-"` // RFC3339 UTC
	Version       string `json:"version" scrub:"-"`
	Commit        string `json:"commit" scrub:"-"`
	Date          string `json:"date" scrub:"-"`
	// Dirty says whether the tree was clean when this binary was built. A support bundle that names
	// a commit for a modified tree describes code the operator is not running.
	Dirty string `json:"dirty" scrub:"-"`
	OS    string `json:"os" scrub:"-"`
	Arch  string `json:"arch" scrub:"-"`

	Router struct {
		Platform string `json:"platform"`
		Release  string `json:"release,omitempty" scrub:"-"` // the firmware's own number
		Target   string `json:"target,omitempty" scrub:"-"`
		Packages string `json:"packages,omitempty" scrub:"-"` // the package architecture
		MemoryMB int64  `json:"memory_mb,omitempty"`
		FreeMB   int64  `json:"free_mb,omitempty"`
		UptimeS  int64  `json:"uptime_s,omitempty"`
	} `json:"router"`

	Core struct {
		Version string `json:"version,omitempty" scrub:"-"`
		// StartError is why the binary does not start on this router, empty when it does.
		StartError string `json:"start_error,omitempty"`
	} `json:"core"`

	Config struct {
		RoutingMode string `json:"routing_mode,omitempty"`
		Gateway     bool   `json:"gateway"`
		Offload     string `json:"offload,omitempty"`
		Demo        bool   `json:"demo"`
	} `json:"config"`

	Profile struct {
		Endpoints    []supportEndpoint `json:"endpoints"`
		Groups       int               `json:"groups"`
		Rules        int               `json:"rules"`
		RoutingLists int               `json:"routing_lists"`
		DeviceGroups int               `json:"device_groups"`
	} `json:"profile"`

	PBR struct {
		Installed  bool     `json:"installed"`
		Zones      int      `json:"zones"`
		Mode       string   `json:"mode"`
		MasqIfaces []string `json:"masq_ifaces,omitempty"`
	} `json:"pbr"`

	// Review is what stands between the saved settings and the ones in force.
	Review struct {
		Verdict   string           `json:"verdict"`
		Pending   bool             `json:"pending"`
		AppliedAt string           `json:"applied_at,omitempty" scrub:"-"` // RFC3339 UTC
		Error     string           `json:"error,omitempty"`
		LastError string           `json:"last_error,omitempty"` // of the last Apply
		Findings  []supportFinding `json:"findings,omitempty"`
	} `json:"review"`

	Watchdog     watchdog.Stats      `json:"watchdog"`
	Health       []health.View       `json:"health,omitempty"`
	Checks       []supportCheck      `json:"checks,omitempty"` // of ChecksRun
	ChecksRun    int                 `json:"checks_run"`
	Capabilities []supportCapability `json:"capabilities,omitempty"`

	Log struct {
		WayHop  []string `json:"wayhop"`
		SingBox []string `json:"sing_box,omitempty"`
	} `json:"log"`
}

// The report keeps the end of each log: enough for what led to a failure, little enough to read through.
const (
	supportLogLines = 200
	supportLineLen  = 600
	supportCoreTail = 20 // of the core's own lines, whatever they say
)

// coreTrouble marks the lines of the core worth a place in the report. At its usual level it writes one for
// every connection of every device: who visited what and when, and nothing about what is broken.
var coreTrouble = regexp.MustCompile(`\b(?:WARN|ERROR|FATAL|PANIC|panic|fatal)\b`)

// buildSupportBundle gathers the redacted diagnostics snapshot. rows are the full check's, from
// healthRows; nil leaves them out.
func (s *Server) buildSupportBundle(ctx context.Context, rows []healthRow) supportBundle {
	c := s.config()
	p := s.store.Profile()

	b := supportBundle{
		WayHopSupport: supportBundleSchema,
		Made:          time.Now().UTC().Format(time.RFC3339),
		Version:       version.Version,
		Commit:        version.Commit,
		Date:          version.Date,
		Dirty:         version.Dirty,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
	}
	b.Config.RoutingMode = c.RoutingMode
	b.Config.Gateway = c.Gateway
	b.Config.Offload = c.Offload
	b.Config.Demo = c.Demo

	b.Profile.Endpoints = []supportEndpoint{}
	for i := range p.Endpoints {
		e := &p.Endpoints[i]
		b.Profile.Endpoints = append(b.Profile.Endpoints, supportEndpoint{
			ID: e.ID, Name: e.Name, Protocol: string(e.Protocol), Engine: string(e.Engine),
			Port: e.Port, Enabled: e.Enabled, HasServer: e.Server != "",
		})
	}
	b.Profile.Groups = len(p.Groups)
	b.Profile.Rules = len(p.Rules)
	b.Profile.RoutingLists = len(p.RoutingLists)
	b.Profile.DeviceGroups = len(p.DeviceGroups)

	if plan := s.installedKernelPlan(); plan != nil {
		b.PBR.Installed = true
		b.PBR.Zones = len(plan.Zones)
		b.PBR.MasqIfaces = plan.MasqIfaces
	}
	b.PBR.Mode = s.routingMode(c)

	capset := s.capabilitySet(ctx, false)
	b.Router.Platform = string(s.detectedPlatform())
	if !c.Demo {
		if rel, ok := platform.DetectOpenWrtRelease(); ok {
			b.Router.Release, b.Router.Target, b.Router.Packages = rel.Release, rel.Target, rel.Arch
		} else if s.detectedPlatform() == platform.Keenetic {
			b.Router.Release = s.planCapabilities(capset).FirmwareRelease
		}
		sys := readSystemInfo()
		b.Router.MemoryMB, b.Router.FreeMB, b.Router.UptimeS = sys.MemTotalKB/1024, sys.MemAvailKB/1024, sys.UptimeS
	}
	b.Core.Version, _, _ = strings.Cut(strings.TrimSpace(s.coreVersion(c)), "\n")
	if e := s.coreVer.startErr.Load(); e != nil {
		b.Core.StartError = *e
	}
	for id, one := range capset.Items {
		if one.State != platform.CapSupported {
			// The evidence may be a program's whole output; its first line names it.
			evidence, _, _ := strings.Cut(one.Evidence, "\n")
			b.Capabilities = append(b.Capabilities, supportCapability{id, string(one.State), one.Detail, evidence})
		}
	}
	slices.SortFunc(b.Capabilities, func(a, b supportCapability) int { return strings.Compare(a.ID, b.ID) })

	if plan, err := s.buildPlan(ctx, false); err != nil {
		b.Review.Error = err.Error()
	} else {
		b.Review.Verdict, b.Review.Pending = plan.Verdict, plan.Pending
		if plan.AppliedAt > 0 {
			b.Review.AppliedAt = time.Unix(plan.AppliedAt, 0).UTC().Format(time.RFC3339)
		}
		for _, f := range plan.Findings {
			b.Review.Findings = append(b.Review.Findings, supportFinding{f.Code, f.Severity, f.Blocks, f.Detail, f.Items})
		}
	}
	if s.failsafe != nil {
		b.Review.LastError = s.failsafe.Status().LastError
	}
	if m := s.liveRollbackFailed(); m != nil {
		b.Review.LastError = strings.TrimPrefix(b.Review.LastError+"; rollback: "+m.Error, "; ")
	}

	for _, r := range rows {
		if r.Status != "na" {
			b.ChecksRun++
		}
		if r.Status == "warn" || r.Status == "fail" {
			b.Checks = append(b.Checks, supportCheck{r.ID, r.Status, r.Label + ": " + r.Summary, r.Detail, r.Fix})
		}
	}

	b.Watchdog = s.supervisionStats()
	if s.monitor != nil {
		b.Health = s.monitor.Snapshot()
	}
	b.Log.WayHop = lastLines(logring.Daemon.Lines(), supportLogLines)
	if s.singbox != nil {
		b.Log.SingBox = coreLines(s.singbox.LogLines())
	}

	newSupportScrub(c, p).all(&b)
	// Cut after the scrub: the half of a key a cut leaves has no shape to know it by.
	for _, lines := range [][]string{b.Log.WayHop, b.Log.SingBox} {
		for i, l := range lines {
			if len(l) > supportLineLen {
				cut := supportLineLen
				for !utf8.RuneStart(l[cut]) {
					cut--
				}
				lines[i] = l[:cut] + "…"
			}
		}
	}
	return b
}

func lastLines(lines []string, n int) []string { return lines[max(0, len(lines)-n):] }

// coreLines are the core's lines about trouble, and its last ones: a core that would not start says why
// there, in lines without a level.
func coreLines(lines []string) []string {
	tail := max(0, len(lines)-supportCoreTail)
	var out []string
	for i, l := range lines {
		if i >= tail || coreTrouble.MatchString(l) {
			out = append(out, l)
		}
	}
	return lastLines(out, supportLogLines)
}

// supportRows runs the checks for the report. A variable: they ask the internet, a test does not.
var supportRows = (*Server).healthRows

// handleSupportBundle (GET /api/support-bundle) streams the redacted diagnostics bundle as a
// downloadable attachment, behind the same access gate as the rest of /api. Carries NO secrets,
// so it is safe to attach to a bug report (contrast /api/backup, which is a personal secret-bearing
// backup). It takes as long as the full check, up to 15 seconds.
func (s *Server) handleSupportBundle(w http.ResponseWriter, r *http.Request) {
	var data bytes.Buffer
	enc := json.NewEncoder(&data)
	enc.SetEscapeHTML(false) // it is read by a person first
	enc.SetIndent("", "  ")
	if err := enc.Encode(s.buildSupportBundle(r.Context(), supportRows(s, r.Context()))); err != nil {
		writeErr(w, http.StatusInternalServerError, "marshal failed: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="wayhop-support.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data.Bytes())
}
