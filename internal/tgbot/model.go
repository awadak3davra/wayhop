package tgbot

import (
	"context"
	"errors"
	"time"

	"wayhop/internal/config"
)

// Backend is everything the bot needs from the daemon. The server package implements it over its
// own internals; tests implement it with a fake. Every method must be safe for concurrent use and
// must return promptly: the caller's context carries the deadline.
type Backend interface {
	Configurator
	// Status is the Dashboard in one value. It never fails as a whole: a part that could not be read
	// is marked unknown inside it.
	Status(ctx context.Context) Status
	// TestExit probes one exit now (the panel's "Test now") and returns its refreshed view.
	TestExit(ctx context.Context, id string) (Exit, error)
	// Events returns the newest failover-log entries, newest first.
	Events(limit int) EventLog
	// Pulse is the cheap part of the state, read every few seconds by the alert watcher.
	Pulse(ctx context.Context) Pulse
	// Boot describes this daemon start, for the "back online" alert.
	Boot() BootInfo
	// ConfirmApply keeps the configuration under test (the panel's Keep) if it is still the test Apply
	// named window (FailSafePulse.Window); ErrWindowChanged when a newer one runs in its place. The
	// check is the daemon's, under its apply lock: a Test Apply holds that lock for its whole run, so
	// the bot's own look at the window cannot see one that is about to be recorded.
	ConfirmApply(ctx context.Context, who Actor, window string) error
	// RollbackApply restores the committed configuration (the panel's Roll back), for the test Apply
	// named window as ConfirmApply.
	RollbackApply(ctx context.Context, who Actor, window string) error
	// Trace explains where traffic to a domain or IP goes: what it resolves to, the live connections
	// and the exits they took, and the configured rules and lists that reference it.
	Trace(ctx context.Context, target string) (Trace, error)
	// Devices lists the LAN clients the router knows (DHCP leases and ARP), with what each moves
	// right now where the router can measure it. It samples for a moment, so it is not instant.
	Devices(ctx context.Context) DeviceList
	// Diagnose runs the Diagnostics page's server-side checks.
	Diagnose(ctx context.Context) []Check
	// Ping and Lookup are the Diagnostics page's ping and DNS tools. Both refuse a target that is not
	// a hostname or an address with ErrBadTarget.
	Ping(ctx context.Context, host string) (PingResult, error)
	Lookup(ctx context.Context, host string) (LookupResult, error)
	// SpeedTest measures throughput the way the Diagnostics page's speed test does, twice: the
	// provider's line (straight out, past the routing core), then either the route traffic with no
	// rule of its own takes through WayHop (exit "") or one exit's own tunnel, bound to its kernel
	// interface so nobody's traffic moves onto it (ErrUnavailable for an exit that is not a kernel
	// tunnel). Each leg moves about 15 MB. One test runs at a time on the router, the panel's
	// included: ErrBusy while another is running. step is told as each leg starts.
	SpeedTest(ctx context.Context, exit string, step func(leg string)) (SpeedReport, error)

	// Maintenance: the panel's own operations, for owners. who asks for what changes the router or hands
	// out its keys, and the daemon checks it again: ErrDenied for anybody but an owner in their own chat.

	// RestartDaemon restarts the whole WayHop service through the init system. The bot's own
	// process goes with it; the answer has to be sent before this is called.
	RestartDaemon(ctx context.Context, who Actor) error
	// RefreshLists re-downloads every routing list that has a source into its cache. Nothing is
	// activated: the refreshed lists take effect on the next Apply.
	RefreshLists(ctx context.Context, who Actor) (ListsRefresh, error)
	// RefreshSubscription re-fetches the imported subscription and adds new connections.
	RefreshSubscription(ctx context.Context, who Actor) (added int, err error)
	// ApplyPreview reviews the saved changes the way Review & Apply does.
	ApplyPreview(ctx context.Context) (ApplyPreview, error)
	// ApplyTest applies the reviewed revision as a test (the fail-safe window, not saved),
	// acknowledging acks, the findings the owner was shown (ApplyPreview.Acks), and no other:
	// ErrReviewChanged when the review holds another one by now, or describes another revision.
	ApplyTest(ctx context.Context, who Actor, rev string, acks []string) error
	// SetRouting is the panel's routing switch: on=false takes WayHop's routing off the router (the
	// tunnels stay up, unrouted, and every client goes out through the WAN), on=true restores the
	// last applied configuration. The configuration itself is not touched either way.
	SetRouting(ctx context.Context, who Actor, on bool) error
	// Backup is the panel's full backup: every connection, group, list and saved server. It holds
	// every secret.
	Backup(ctx context.Context, who Actor) (name string, data []byte, err error)
	// UpdateCheck asks whether a newer WayHop exists (the Components page's self row). It may reach
	// GitHub, so the bot calls it on a button and once a day, never per status.
	UpdateCheck(ctx context.Context) UpdateInfo
	// UpdateInstall downloads, verifies and swaps in WayHop version, then restarts the service.
	UpdateInstall(ctx context.Context, who Actor, version string) (UpdateResult, error)

	// Say is one of the router's own sentences (a finding's title, a refusal) as the panel words it in
	// lang, unchanged when its dictionary has none.
	Say(lang, sentence string) string

	// ClaimDigest records that the daily summary for day ("2006-01-02", the router's date) is going
	// out and reports whether it had not been already. The record outlives the process, so a daemon
	// restarted in the digest's half hour does not send it twice.
	ClaimDigest(day string) bool
}

// UpdateInfo is the answer to "is there a newer WayHop?".
type UpdateInfo struct {
	Current   string
	Latest    string
	Available bool   // a newer release exists and this build can install it
	Decided   bool   // the versions could be compared at all
	Managed   string // the package manager that owns the binary ("apk", "opkg"); "" = self-managed
	NoChannel bool   // the release list is not published: this build does not self-update
	Auto      bool   // auto-update is on
	Err       string // why the check failed: a sentence of the panel's dictionary
	Busy      bool   // an update is being installed or judged now: nothing else is known until it ends
	// Note is the last update's outcome when it is news: a rollback or a failure the update
	// supervisor recorded, in the reader's language; nil = none.
	Note func(lang string) string `json:"-"`
}

// UpdateResult is what an install did.
type UpdateResult struct {
	Installed  string
	Restarting bool
	Note       string
}

// ErrUnavailable is an operation this daemon cannot do here (the demo has no init system).
var ErrUnavailable = errors.New("not available on this router")

// ListsRefresh is the outcome of a routing-list refresh.
type ListsRefresh struct {
	Lists   int         // lists with a source
	Changed int         // lists whose content changed
	Failed  []FeedIssue // lists whose feed failed; each keeps what it had, if anything
	// Unreached lists were not asked: the refresh ran out of time first.
	Unreached int
}

// ApplyPreview is what an Apply would do now.
type ApplyPreview struct {
	Pending      bool
	Rev          string   // the revision the review describes; ApplyTest applies exactly that
	Count        int      // number of changes, 0 when not counted
	MayInterrupt bool     // connections may drop briefly
	Blockers     []string // titles of findings that block an Apply; the panel is where they are fixed
	Confirms     []string // titles of findings an Apply acknowledges
	Acks         []string // the ids of those findings
}

// ErrReviewChanged refuses an Apply whose question no longer says what it would do: the configuration
// changed, or the review found something nobody was asked about.
var ErrReviewChanged = errors.New("the review changed since the question was asked, so nothing was changed")

// DaemonError is a refusal in the router's own sentences: what is wrong, and what to do about it.
type DaemonError struct{ Message, Remedy string }

func (e *DaemonError) Error() string {
	if e.Remedy == "" {
		return e.Message
	}
	return e.Message + ". " + e.Remedy
}

// ErrBadTarget is the refusal of a target that is not a hostname or an IP address.
var ErrBadTarget = errors.New("not a domain name or an IP address")

// ErrWindowChanged is the refusal of a Keep or Roll back whose test Apply a newer one replaced while
// the decision waited for the daemon: nothing was changed.
var ErrWindowChanged = errors.New("a newer test Apply replaced the one this decision was for, so nothing was changed")

// ErrBusy refuses what the router runs one at a time while another run is under way.
var ErrBusy = errors.New("already running")

// The legs of a speed test.
const (
	LegLine  = "line"  // the provider's line, past the routing core
	LegRoute = "route" // the default route through WayHop, or one exit's tunnel
)

// SpeedReport is one speed test.
type SpeedReport struct {
	Line  SpeedLeg
	Route SpeedLeg
	// Exit names the exit measured on its own; "" when Route is the default route through WayHop.
	Exit string
	// Via names the default route by the configured rules ("Auto (fastest) → nl-main") when Route
	// measured it.
	Via string
	// Direct: by the configured rules the test's site goes straight out, so the route through WayHop
	// is the line itself; Blocked: a rule blocks it. Either way Route is Skipped.
	Direct, Blocked bool
	// ByRule: a rule or list names the test's site, so Direct or Blocked is that rule's doing, not
	// the default route's.
	ByRule bool
	// Native: the router routes natively, without sing-box, so there is no default route through
	// the core to measure and Route is Skipped.
	Native bool
}

// SpeedLeg is one measured path.
type SpeedLeg struct {
	Skipped bool   // not measured (see SpeedReport for why)
	Err     string // the measurement failed
	// NoAnswer: it failed because the path took the requests and answered none in time, as a dead
	// tunnel does. Err still holds the details.
	NoAnswer bool
	// Through, on the line leg: the tunnel the router's own traffic left by, which makes the leg
	// that tunnel's speed and not the provider's line.
	Through  string
	DownMbps float64
	UpMbps   float64 // 0 when the upload did not complete
	// UpMissed: the upload was tried and not measured; the view says so instead of leaving it out.
	UpMissed  bool
	LatencyMs int // negative when the latency probe did not complete
}

// Trace is where traffic to one destination goes.
type Trace struct {
	Target       string
	IPs          []string
	ResolveError string
	// Live counts the live connections to the target by the exit they took (an outbound tag). This
	// is the ground truth; the configured matches below say what could route it.
	Live       map[string]int
	Configured []TraceMatch
	Maybe      []TraceMatch // geo and remote sets that may also match; they cannot be checked here
	Note       string
}

// TraceMatch is a rule, list or kernel zone that references the target.
type TraceMatch struct {
	Kind string // rule | list | kernel-zone
	ID   string
	Name string // the list's or rule's display name, ID when it has none
	Why  string
	Via  string // outbound tag
}

// Device is one LAN client.
type Device struct {
	Name  string // hostname, "" when unknown
	IP    string
	MAC   string
	Group string // the device group it belongs to, "" for none
	// Down and Up are bytes per second over a short sample, when DeviceList.Measured, over its IPv4
	// address and the IPv6 ones the neighbour table ties to its MAC.
	Down, Up int64
	// FastPath: some of its connections run on a flowtable fast path that does not count them, so
	// what it moves there is unknown rather than nothing.
	FastPath bool
}

// DeviceList is the LAN and, where the router keeps per-connection byte counts, who is using it.
type DeviceList struct {
	Devices []Device
	// Measured: Down and Up were sampled. False where there is no connection table or it counts no
	// bytes: a list of idle devices would then be a false answer, so none is given.
	Measured bool
}

// Check is one row of the Diagnostics battery.
type Check struct {
	ID      string
	Label   string
	Status  string // pass | warn | fail | na
	Summary string
	Fix     string
}

// PingResult is one ping from the router.
type PingResult struct {
	Target  string
	Ran     bool // a measurement was taken at all
	OK      bool
	LossPct int     // -1 unknown
	AvgMs   float64 // -1 unknown
}

// LookupResult is one DNS lookup through the router's resolver.
type LookupResult struct {
	Target string
	IPs    []string
	CNAME  string
	Err    string
}

// Pulse is what the alert watcher compares from one tick to the next.
type Pulse struct {
	// RoutingOff: WayHop's routing is switched off. Every exit the stopped core carried fails at once
	// then, by design, so the watcher holds back exit and uplink news while it is set.
	RoutingOff bool
	// KillSwitchHeld: routing is off and the kill-switched lists stay blocked.
	KillSwitchHeld bool
	LocalFault     bool
	Core           CorePulse
	FailSafe       FailSafePulse
	Mem            MemPulse
	Disk           DiskPulse
	Update         UpdatePulse
}

// UpdatePulse is a WayHop update that was rolled back or failed since this daemon started.
type UpdatePulse struct {
	At  int64                    // when, which tells one result from the next
	Say func(lang string) string `json:"-"` // what happened, in the reader's language; nil = no news
}

// CorePulse is the crash-restart supervisor's view of sing-box.
type CorePulse struct {
	Supervised bool // WayHop wants it running
	Alive      bool
	Restarts   int // crash-restart attempts since the daemon started
	Failed     int // attempts whose start failed
	LastError  string
}

// FailSafePulse is the test-Apply window.
type FailSafePulse struct {
	Pending bool   // the window is running
	Live    bool   // a tested configuration runs unsaved
	Phase   string // the fail-safe phase: armed, degraded, committed, rolled_back, ...
	// Reason is why the window rolled back (failsafe.Reason*): "timeout" when its keep window ended
	// without Keep, which is neither a lost connection nor a pressed Roll back.
	Reason      string
	SecondsLeft int
	LastError   string
	// Checked and CheckOK are the last connectivity check: an automatic rollback follows a failed
	// one, a rollback somebody pressed does not.
	Checked bool
	CheckOK bool
	// Window names the test Apply that is pending or runs unsaved ("" when unknown). Keep and Roll
	// back buttons carry it, so a button left from an earlier window cannot decide this one.
	Window string
	// Committed is the committed revision named as Window names a test Apply. A Test that was kept
	// keeps its name there, which tells a Keep from a newer Test replacing it when both happen between
	// two pulses.
	Committed string
	// RollbackOutstanding: a rollback of the tested configuration failed part way and is not finished
	// (the daemon's record, whatever the window's phase says), with its error. Keep is refused while
	// it is set; Roll back retries.
	RollbackOutstanding bool
	RollbackError       string
}

// MemPulse is RAM use.
type MemPulse struct {
	Known   bool
	UsedPct float64
}

// DiskPulse is the free space on the filesystem WayHop lives on (its binary, and on most installs
// its configuration): a router's overlay is a few tens of MB, and once it is full a settings save,
// an Apply and an update all fail.
type DiskPulse struct {
	Known     bool
	FreeBytes uint64
}

// BootInfo describes the daemon start.
type BootInfo struct {
	DaemonStart time.Time
	RouterUp    time.Duration // the router's uptime when the daemon started; 0 = unknown
	LastSeen    time.Time     // the last heartbeat before this start; zero = none recorded
	Version     string
	// UpdateNote is an update rolled back or failed just before this start, in the reader's language;
	// nil = none.
	UpdateNote func(lang string) string `json:"-"`
}

// Store persists the bot's settings. Update runs fn on a copy and saves the result atomically.
type Store interface {
	Telegram() config.Telegram
	UpdateTelegram(fn func(*config.Telegram) error) error
}

// Status is a point-in-time picture of the router.
type Status struct {
	At      time.Time
	Version string
	Demo    bool

	Core       Core
	ExitIP     ExitIP
	Exits      []Exit
	Groups     []Group
	LocalFault bool // every exit failed at once: the uplink, not the tunnels
	System     System
	Traffic    Rates
	Changes    Changes
	FailSafe   FailSafe
	Update     SelfUpdate
	// Feeds are the routing lists whose feed refreshes are failing (see FailingFeeds).
	Feeds []FeedIssue
	// Routing is the routing switch.
	Routing Routing
}

// Routing is the routing switch's state. The zero value is "on": WayHop routes.
type Routing struct {
	Off   bool
	Since time.Time // when it was switched off (zero when unknown)
	By    string    // "panel" | "telegram"
	Err   string    // why removing or restoring routing last failed; "" = clean
	// KillSwitch: with routing off, the kill-switched lists stay blocked; with it on, they would stay
	// blocked if it were switched off. Their traffic is never sent to the provider either way.
	KillSwitch bool
}

// Core is the routing core's state.
type Core struct {
	Available  bool // sing-box is installed
	Running    bool
	NativeOnly bool // the live profile needs no sing-box: an absent core is by design
	Restarts   int  // crash-restarts since the daemon started
}

// ExitIP is the public address traffic leaves from, as the exit-IP lookup saw it.
type ExitIP struct {
	Known   bool
	IP      string
	Country string // "Netherlands"
	Code    string // ISO 3166-1 alpha-2, "NL"
	City    string
	Org     string
}

// Exit is one endpoint as the health monitor sees it.
type Exit struct {
	ID          string
	Name        string
	Kind        string // protocol, e.g. "wireguard", "vless"
	State       string // alive | down | unknown
	LatencyMs   int
	AvgLatency  int
	SuccessRate int // percent
	UptimeS     int64
	SinceStartS int64 // health.View.SinceStartS: up since before WayHop started, that long ago
	RateUp      int64 // bytes per second
	RateDown    int64
	// BytesUp and BytesDown are the running totals the monitor attributes to the exit, which the
	// daily digest turns into a day's traffic by difference. 0 = not measured.
	BytesUp   int64
	BytesDown int64
	Cause     string // why it is down, from the knowledge base
	Fix       string
	// CauseID names the cause: the two the monitor words itself ("no-response", "engine-missing")
	// are translated; a knowledge-base entry keeps its own words.
	CauseID string
	// Group marks the health of a failover group, which the monitor probes like an exit. It is
	// shown on the group's line and left out of the exit list and counts.
	Group bool
	// Tunnel: a kernel tunnel (WireGuard, AmneziaWG), whose speed can be measured on its own by
	// binding to its interface, moving nobody's traffic.
	Tunnel bool
}

// Exit states, as the health monitor reports them.
const (
	StateAlive   = "alive"
	StateDown    = "down"
	StateUnknown = "unknown"
)

// Group is a failover/selector group and the member the core elected.
type Group struct {
	ID      string
	Name    string
	Members []string // exit ids
	Elected string   // the member exit's id, "" when unknown (never an interface name)
}

// System is the router's resources.
type System struct {
	Known      bool
	MemUsedPct float64
	Load1      float64
	UptimeS    int64
	TempC      float64 // 0 = unavailable
}

// Rates is the current throughput.
type Rates struct {
	Known bool
	Up    int64 // bytes per second
	Down  int64
}

// Changes is the saved-but-not-applied state.
type Changes struct {
	Known   bool // false: could not be read (the configuration was being written)
	Pending bool
	Never   bool // no configuration was ever applied on this router
	Count   int  // number of changes when the review could count them, 0 = not counted
}

// FeedIssue is a routing list whose feed failed its last refresh. The list keeps the content it last
// got, so the sites it held still route; the ones added upstream since do not.
type FeedIssue struct {
	List  string    // the list's name
	Fails int       // refreshes in a row that failed
	Since time.Time // the first of them
	Err   string    // why the last one failed, credentials removed
	// Empty: the list has nothing from its feeds, so it routes nothing of theirs: it never loaded,
	// or it was given new feeds that have not loaded yet.
	Empty bool
}

// feedFailing is how many refreshes in a row must fail before a list is named: one failure is often
// a blip of the feed's host, two at least an hour apart are not (the server counts no closer).
const feedFailing = 2

// FailingFeeds is the lists worth naming: those whose feed failed feedFailing refreshes in a row.
func (s Status) FailingFeeds() []FeedIssue {
	var out []FeedIssue
	for _, f := range s.Feeds {
		if f.Fails >= feedFailing {
			out = append(out, f)
		}
	}
	return out
}

// FailSafe is the test-Apply window.
type FailSafe struct {
	Armed     bool
	Remaining time.Duration
	Health    string // up | down | unknown: the last connectivity check
	Window    string // the test Apply under way (see FailSafePulse.Window)
	// RollbackOutstanding: a failed rollback of that test Apply is not finished (see FailSafePulse),
	// armed window or not; the status then offers Roll back alone.
	RollbackOutstanding bool
}

// SelfUpdate is the self-updater's view.
type SelfUpdate struct {
	Available bool
	Latest    string
}

// Event is one failover-log entry.
type Event struct {
	At        time.Time
	Kind      string // down | up | switch
	ID        string
	Name      string
	From, To  string
	LatencyMs int
	// Underlay is a carried tunnel's carrier event (fail | switch | direct | down | back | manual), ""
	// for any other entry; From/To are then carrier names and TookS how long the move took.
	Underlay string
	TookS    int
	// Detail is why a "list_update" event (From: applied | held | reverted) was held or reverted.
	Detail string
}

// EventLog is a page of the failover log.
type EventLog struct {
	Known  bool // false: the log could not be read at all (no monitor)
	Events []Event
	Since  time.Time // the log covers nothing before this (it is RAM-only)
	Total  int
}

// Health is the headline verdict of a Status.
type Health int

// Headline verdicts, from best to worst.
const (
	HealthGood Health = iota
	HealthNotSetUp
	HealthRoutingOff
	HealthTesting
	HealthDegraded
	HealthLocalFault
	HealthDown
)

// Verdict reduces a Status to its headline.
func (s Status) Verdict() Health {
	up, down := s.ExitCounts()
	coreDown := s.Core.Available && !s.Core.Running && !s.Core.NativeOnly
	switch {
	case s.Routing.Off:
		// Switched off on purpose: the stopped core and the exits it carried are not news.
		return HealthRoutingOff
	case s.Changes.Never && !s.Core.Running && up == 0 && !s.FailSafe.Armed:
		// Nothing was applied yet, so nothing of WayHop's carries traffic: neither well nor badly.
		return HealthNotSetUp
	case coreDown:
		return HealthDown
	case s.LocalFault:
		return HealthLocalFault
	case down > 0 && up == 0:
		return HealthDown
	case s.FailSafe.Armed:
		return HealthTesting
	case down > 0:
		return HealthDegraded
	}
	return HealthGood
}

// ExitCounts is how many exits are up and down; unknown ones count as neither.
func (s Status) ExitCounts() (up, down int) {
	for _, e := range s.Exits {
		if e.Group {
			continue
		}
		switch e.State {
		case StateAlive:
			up++
		case StateDown:
			down++
		}
	}
	return up, down
}

// ExitByID finds an exit in the status.
func (s Status) ExitByID(id string) (Exit, bool) {
	for _, e := range s.Exits {
		if e.ID == id {
			return e, true
		}
	}
	return Exit{}, false
}
