// Package config loads and persists the wayhop daemon configuration.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"wayhop/internal/atomicfile"
	"wayhop/internal/generator"
	"wayhop/internal/salvage"
)

// Ports is the reserved port block wayhop owns. Each is user-editable so the
// daemon can dodge conflicts with the router OS and other services
// (see docs/CONFLICTS.md #1 in the development repository).
type Ports struct {
	UI    int `json:"ui"`    // web panel
	Clash int `json:"clash"` // sing-box Clash API (external_controller)
	DNS   int `json:"dns"`   // local DNS
	Mixed int `json:"mixed"` // local mixed (socks+http) inbound
}

// Probe is the loopback port of the probe inbound (generator/probe.go), derived rather than stored:
// a Settings save sends only the four ports above, so a stored fifth would be lost on every save. It
// is the mixed port plus 10000 (away from the 789x ports mihomo and its kin take by default), moved
// up past any of the other four and past the engine plugins' SOCKS block (17900-17999, generator
// basePluginPort) - two listeners on one port would stop the core; 0 when nothing in range is free.
func (p Ports) Probe() int {
	base := p.Mixed + 10000
	if base > 65535 {
		base = p.Mixed - 10000
	}
	for port := base; port < base+10 && port >= 1 && port <= 65535; port++ {
		if port >= pluginPortFirst && port < pluginPortEnd {
			continue
		}
		if port != p.UI && port != p.Clash && port != p.DNS && port != p.Mixed {
			return port
		}
	}
	return 0
}

// Clash describes how to reach sing-box's Clash API.
type Clash struct {
	Controller string `json:"controller"` // host:port, e.g. 127.0.0.1:9090
	Secret     string `json:"secret"`     // bearer secret, may be empty
}

// SingBox locates the sing-box binary and its generated config.
type SingBox struct {
	Bin    string `json:"bin"`    // path to the sing-box executable
	Config string `json:"config"` // path to the generated config.json
}

// Flash tunes flash-wear protection (internal/ramdir, internal/writebehind, store feed caches).
// Every zero value means the default; hand-edited in config.json, not exposed in Settings.
type Flash struct {
	// RuntimeDir is the RAM (tmpfs) directory for runtime-only state; "" = /tmp/wayhop/state. A
	// directory that is not tmpfs/ramfs is not used (the state stays in memory).
	RuntimeDir string `json:"runtime_dir,omitempty"`
	// RAMBudgetMB caps the RAM WayHop spends to spare flash (RAM-dir files + write-behind buffers);
	// 0 = 4 MB.
	RAMBudgetMB int `json:"ram_budget_mb,omitempty"`
	// MinFreeMB: below this MemAvailable nothing is buffered in RAM, writes go straight to flash;
	// 0 = 32 MB.
	MinFreeMB int `json:"min_free_mb,omitempty"`
	// CacheFlushHours is the shortest gap between two flash writes of the routing-list feed caches
	// (list-cache.json); they are also written on shutdown and when Apply commits. 0 = 24.
	CacheFlushHours int `json:"cache_flush_hours,omitempty"`
}

// Updater configures engine-binary version management (see internal/updater).
type Updater struct {
	Arch    string   `json:"arch"`    // override; empty = autodetect from the running binary
	Mirrors []string `json:"mirrors"` // GitHub URL prefixes tried in order; "" = direct
	// SelfRepo is the GitHub "owner/name" WayHop updates ITSELF from (its own
	// CI release builds). Empty → the built-in default (updater.DefaultSelfRepo).
	SelfRepo string `json:"self_repo,omitempty"`
	// AutoUpdate, when true, lets WayHop auto-install a newer release of ITSELF
	// (checked daily in the background) and restart. Default off — opt-in.
	AutoUpdate bool `json:"auto_update,omitempty"`
	// DownloadVia is the outbound a component download leaves through: an endpoint or group id, or
	// empty for the router's ordinary path (the provider).
	//
	// It exists because the ordinary path is exactly what may be unusable. On a live network
	// GitHub is reachable today and may not be tomorrow, and a router that cannot reach a release
	// cannot install the very engine that would carry it around the block — the failure feeds itself.
	// Routing lists already carry this idea per list (RoutingList.DownloadVia); this is the same
	// question for the one download the router makes about itself.
	//
	// Enforced by binding the download socket to that outbound's interface, so it holds for the
	// release metadata and the asset bytes alike, without touching the routing plane.
	DownloadVia string `json:"download_via,omitempty"`
	// Components are the per-component update preferences (C4B-U7), by component id: "self" for
	// WayHop, otherwise an engine id ("sing-box", "amneziawg-go", "tg-ws-proxy"). A component with no
	// entry, or a field left out, takes the default (ComponentCheck, ComponentAuto).
	Components map[string]ComponentUpdate `json:"components,omitempty"`
	// AutoWindow is when a component may install by itself, "HH:MM-HH:MM" in the router's local
	// time (it may wrap past midnight). Empty = DefaultAutoWindow.
	AutoWindow string `json:"auto_window,omitempty"`
}

// DefaultAutoWindow is when components install by themselves unless Updater.AutoWindow says otherwise.
const DefaultAutoWindow = "04:00-05:00"

// ComponentUpdate is one component's update preferences. nil = the default.
type ComponentUpdate struct {
	// Check: check daily and tell me when an update is available. Default on.
	Check *bool `json:"check,omitempty"`
	// Auto: install an update by itself inside AutoWindow, check it and put the previous build back if
	// the check fails. Default on only for the Telegram bridge (ComponentAutoDefault); WayHop follows AutoUpdate.
	Auto *bool `json:"auto,omitempty"`
}

// ComponentAutoDefault reports whether a component installs by itself when nobody chose: only the
// components whose install does not restart the routing core.
func ComponentAutoDefault(id string) bool { return id == "tg-ws-proxy" }

// ComponentCheck reports whether component id is checked daily.
func (u Updater) ComponentCheck(id string) bool {
	if c, ok := u.Components[id]; ok && c.Check != nil {
		return *c.Check
	}
	return true
}

// ComponentAuto reports whether component id installs updates by itself. sing-box never does: its
// install restarts the routing core, so it is only ever offered for review.
func (u Updater) ComponentAuto(id string) bool {
	if id == "sing-box" {
		return false
	}
	if c, ok := u.Components[id]; ok && c.Auto != nil {
		return *c.Auto
	}
	if id == "self" {
		// WayHop replacing itself stays the operator's opt-in (the older toggle): turning it on by
		// default would swap a hand-installed build for the release overnight on every upgrade.
		return u.AutoUpdate
	}
	return ComponentAutoDefault(id)
}

// FailSafe configures Apply rollback behaviour (see internal/failsafe).
type FailSafe struct {
	Target     string `json:"target"`      // connectivity-check host (default 1.1.1.1)
	AutoReboot bool   `json:"auto_reboot"` // allow auto-reboot as the last resort (opt-in)
}

// Watchdog configures crash-restart supervision (see internal/watchdog).
type Watchdog struct {
	// NotifyURL, when set, receives a POST {"text":"…"} on each crash-restart
	// (e.g. a Telegram bot webhook). Empty = alerts off (the default).
	NotifyURL string `json:"notify_url"`
}

// Auth stores only the operator identity and a versioned password KDF record. Session and CSRF
// tokens are process-local and never persisted. Empty fields mean first-run setup is required.
type Auth struct {
	Username     string `json:"username,omitempty"`
	PasswordHash string `json:"password_hash,omitempty"`
	// Disabled records that the operator was asked for a password and deliberately declined. It is a
	// THIRD state, distinct from the empty struct: empty means "nobody has answered the question yet"
	// and the panel blocks on first-run setup, while Disabled means "answered, and the answer was no".
	//
	// Persisted on purpose. The alternative — treating a missing password as "open" — would make an
	// interrupted first run indistinguishable from a decision, and a panel that holds every tunnel's
	// private key would then open itself because somebody closed the tab. This way the open state is
	// something a human chose, survives restarts, and can be read back and shown.
	Disabled bool `json:"disabled,omitempty"`
	// Tokens are the API tokens scripts sign in with (server/apitoken.go). Each keeps the SHA-256 of
	// the token, never the token: it is shown once, when it is made.
	Tokens []APIToken `json:"tokens,omitempty"`
}

// MaxAPITokens bounds Auth.Tokens; a request checks its token against every one.
const MaxAPITokens = 20

// WarpAccount is a Cloudflare WARP device registration: its id, the token that reads or deletes it,
// and the WireGuard private key it was registered with. Token and key are secrets.
type WarpAccount struct {
	ID         string `json:"id"`
	Token      string `json:"token"`
	PrivateKey string `json:"private_key"`
	Created    int64  `json:"created"`
}

// APIToken is one API token. Scope is "read" (state, health, traffic, never a key or a link) or
// "write" (what a signed-in session can do, except managing the account and its tokens).
type APIToken struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Scope   string `json:"scope"`
	Hash    string `json:"hash"`
	Created int64  `json:"created"`
}

// Subscription configures import and optional refresh of an upstream subscription.
type Subscription struct {
	// ID names the subscription to the panel and the API: PrimarySubID for Config.Subscription, a
	// generated "sub-…" for each of Config.MoreSubscriptions. Empty on the primary in a file an older
	// build wrote; SubByID and SubList read it as PrimarySubID.
	ID string `json:"id,omitempty"`
	// Name is what the panel calls it: the provider's Profile-Title at import, or the operator's.
	Name string `json:"name,omitempty"`
	// URL is the last imported subscription URL, kept so an opt-in periodic
	// refresh can re-fetch it and ADD any newly-rotated endpoints. Empty when
	// the user only ever pasted text (nothing to refresh).
	URL string `json:"url,omitempty"`
	// RefreshHours controls auto-refresh of URL: 0 = OFF (opt-in default); >0 =
	// re-fetch every N hours and add new endpoints (never deletes).
	RefreshHours int `json:"refresh_hours,omitempty"`
	// UserAgent is sent when fetching URL. Provider panels choose the format by it (one answers
	// "sing-box" with sing-box JSON and "clash.meta" with Clash YAML) and some refuse a client they do
	// not know; empty sends "wayhop". Kept with URL so the scheduled refresh asks the same way.
	UserAgent string `json:"user_agent,omitempty"`
	// HWID is sent as x-hwid (with x-device-os) on every fetch of URL; empty = off. Provider panels
	// with a device limit (Remnawave) tie the subscription to it and answer 404 to a fetch without
	// one. Either GeneratedHWID or the operator's; never derived from a serial or a MAC. Set only
	// with URL, by an import that fetched it. It identifies this router to the provider, so an
	// export without secrets masks it; a restore brings it back.
	HWID string `json:"hwid,omitempty"`
	// GeneratedHWID is WayHop's own ID (16 random hex), made by the first import with "generate" and
	// kept from then on: switching the HWID off or to the operator's own never clears it, so going
	// back to "generate" presents the same device, where a new ID would take another device slot.
	// Masked and restored like HWID.
	GeneratedHWID string `json:"generated_hwid,omitempty"`
	// Include and Exclude filter the subscription's entries by name (and by server address when
	// MatchServer is set), on import and on every refresh: comma-separated case-insensitive
	// substrings, or one regular expression written between slashes (/^(de|nl)/). An empty Include
	// keeps everything; Exclude wins over Include.
	Include     string `json:"include,omitempty"`
	Exclude     string `json:"exclude,omitempty"`
	MatchServer bool   `json:"match_server,omitempty"`
	// Prune removes, on refresh, the endpoints this subscription created that are no longer in it
	// (an endpoint something still uses is kept and reported instead). nil is OFF: a subscription
	// imported before this setting existed keeps its additive refresh, so an upgrade deletes nothing.
	// An import of a new URL turns it on unless the operator already chose.
	Prune *bool `json:"prune,omitempty"`
	// TargetGroup is the exit group the operator added this subscription's servers to at import.
	// A refresh adds the new servers it brings to that group too, when they can run and the group
	// chooses by itself (fastest or in order); never to a manual group, whose member the operator
	// picks. "" = off.
	TargetGroup string `json:"target_group,omitempty"`
}

// RouteHints configures the hints for sites that do not open directly.
type RouteHints struct {
	// Off stops counting and checking altogether.
	Off bool `json:"off,omitempty"`
	// Ignore are the names (or addresses, for an unnamed hint) the operator set aside.
	Ignore []string `json:"ignore,omitempty"`
}

// MaxRouteHintIgnore bounds the set-aside list.
const MaxRouteHintIgnore = 200

// PruneOn reports whether a refresh removes endpoints the subscription dropped.
func (s Subscription) PruneOn() bool { return s.Prune != nil && *s.Prune }

// PrimarySubID is the ID of Config.Subscription.
const PrimarySubID = "main"

// MaxSubscriptions bounds how many subscriptions one router keeps.
const MaxSubscriptions = 16

// isPrimary reports whether id names Config.Subscription: "" (the first, whichever it is) or its own
// ID. PrimarySubID names it only while it has no other ID: once the primary is deleted and the next
// one moves into its place, that one keeps its "sub-…" ID, and a stale page still sending "main"
// must not reach it.
func (c *Config) isPrimary(id string) bool {
	return id == "" || id == SubIDOf(c.Subscription)
}

// SubByID returns the subscription with this ID, or nil. "" is Config.Subscription, and so is
// PrimarySubID while the primary has no ID of its own.
func (c *Config) SubByID(id string) *Subscription {
	if c.isPrimary(id) {
		return &c.Subscription
	}
	for i := range c.MoreSubscriptions {
		if c.MoreSubscriptions[i].ID == id {
			return &c.MoreSubscriptions[i]
		}
	}
	return nil
}

// SubList returns every subscription, the primary first, each with its ID set.
func (c *Config) SubList() []Subscription {
	out := make([]Subscription, 0, 1+len(c.MoreSubscriptions))
	p := c.Subscription
	if p.ID == "" {
		p.ID = PrimarySubID
	}
	out = append(out, p)
	return append(out, c.MoreSubscriptions...)
}

// SubIDOf is the ID SubList gives sub: its own, or PrimarySubID for an unnamed primary.
func SubIDOf(sub Subscription) string {
	if sub.ID == "" {
		return PrimarySubID
	}
	return sub.ID
}

// RemoveSub removes the subscription with this ID. Removing the primary moves the next one into
// its place, so Config.Subscription is always the first. It reports whether one was removed.
func (c *Config) RemoveSub(id string) bool {
	if c.isPrimary(id) {
		gen := c.Subscription.GeneratedHWID // the router's own device ID outlives any one subscription
		if len(c.MoreSubscriptions) == 0 {
			c.Subscription = Subscription{GeneratedHWID: gen}
			return true
		}
		c.Subscription = c.MoreSubscriptions[0]
		c.MoreSubscriptions = append([]Subscription(nil), c.MoreSubscriptions[1:]...)
		if c.Subscription.GeneratedHWID == "" {
			c.Subscription.GeneratedHWID = gen
		}
		return true
	}
	for i := range c.MoreSubscriptions {
		if c.MoreSubscriptions[i].ID == id {
			c.MoreSubscriptions = append(c.MoreSubscriptions[:i:i], c.MoreSubscriptions[i+1:]...)
			return true
		}
	}
	return false
}

// CloneSubs gives c its own copy of MoreSubscriptions (and of each Prune), so a snapshot does not
// share them with the live config.
func (c *Config) CloneSubs() {
	if c.MoreSubscriptions == nil {
		return
	}
	subs := make([]Subscription, len(c.MoreSubscriptions))
	copy(subs, c.MoreSubscriptions)
	for i := range subs {
		if subs[i].Prune != nil {
			v := *subs[i].Prune
			subs[i].Prune = &v
		}
	}
	c.MoreSubscriptions = subs
}

// DNSAutoFastest is the opt-in daily switch of the DNS plane's default resolver to the fastest one of
// the encrypted quick list. Last* describe the last switch it staged: written once per switch (flash),
// never per measurement; the RAM-only decisions in between ("kept") are not persisted.
type DNSAutoFastest struct {
	Enabled      bool      `json:"enabled"`
	LastSwitchAt time.Time `json:"last_switch_at,omitzero"`
	LastFrom     string    `json:"last_from,omitempty"` // resolver names, as the card says them
	LastTo       string    `json:"last_to,omitempty"`
	LastToID     string    `json:"last_to_id,omitempty"` // quick-list id of LastTo
	LastFromMs   int       `json:"last_from_ms,omitempty"`
	LastToMs     int       `json:"last_to_ms,omitempty"`
}

// Backup configures the scheduled LOCAL auto-backup — a safety net so the whole setup
// (profile + saved servers + routing knobs) is recoverable before a firmware reflash or a
// bad change. Opt-in: AutoHours<=0 disables it (the default). Never touches routing; only
// writes files under Dir. Same bundle format as GET /api/backup, restorable via the panel.
type Backup struct {
	AutoHours int    `json:"auto_hours,omitempty"` // write a backup every N hours; 0 = OFF (default)
	KeepN     int    `json:"keep_n,omitempty"`     // retain the newest N backups; <=0 → 14
	Dir       string `json:"dir,omitempty"`        // backup directory; "" → <DataDir>/backups
}

// Telegram configures the built-in Telegram bot (see internal/tgbot). It is written only by its own
// panel endpoints and by the bot itself (pairing adds a chat), never by the bulk Settings PUT, so a
// Settings save cannot drop a paired chat or blank the token.
type Telegram struct {
	Enabled bool `json:"enabled,omitempty"`
	// Token is the @BotFather token: a bearer credential for the whole bot. Never returned by the
	// API, masked in exports, scrubbed from errors.
	Token string `json:"token,omitempty"`
	// APIBase replaces https://api.telegram.org, e.g. a self-hosted telegram-bot-api server or a
	// reverse proxy where Telegram is blocked. Empty = the public Bot API.
	APIBase string `json:"api_base,omitempty"`
	// Via is the outbound the bot's API traffic leaves through: an endpoint or group id, or empty
	// for the router's ordinary path. Same socket-binding mechanism as Updater.DownloadVia.
	Via string `json:"via,omitempty"`
	// Chats are the paired chats. Nothing else can talk to the bot.
	Chats []TelegramChat `json:"chats,omitempty"`
	// AlertsOff lists alert kinds switched off (see tgbot.AlertKinds). Empty = every alert on.
	AlertsOff []string `json:"alerts_off,omitempty"`
	// QuietFrom/QuietTo ("23:00", "07:30", router local time) hold non-critical alerts, which are
	// delivered as one summary when the window ends. Both empty = no quiet hours.
	QuietFrom string `json:"quiet_from,omitempty"`
	QuietTo   string `json:"quiet_to,omitempty"`
	// Digest is the local time ("08:30") of the daily summary; empty = no digest.
	Digest string `json:"digest,omitempty"`
	// StaleMenus lists chats that stopped being an owner or a viewer (unpaired, or made alerts-only)
	// and may still show the command menu the bot gave them. The bot takes each menu back and drops
	// the chat from the list, whether the change was made while it ran or while it was off.
	StaleMenus []int64 `json:"stale_menus,omitempty"`
	// Control is what the owner chats may do: "" everything the bot offers, "basic" status and
	// maintenance only, with no change of the configuration.
	Control string `json:"control,omitempty"`
	// PINHash is the argon2id record of the PIN an owner types before the bot changes the router. Set in
	// the panel only; kept out of every answer and export like the token.
	PINHash string `json:"pin_hash,omitempty"`
	// Expire lists messages the bot sent and has to delete at a set time: a backup holds the router's
	// keys. Stored, so that a restart in between does not leave it in the chat.
	Expire []TelegramExpiry `json:"expire,omitempty"`
}

// TelegramBasic is Telegram.Control for status and maintenance only.
const TelegramBasic = "basic"

// MaxTelegramExpiry bounds Telegram.Expire.
const MaxTelegramExpiry = 20

// TelegramExpiry is a message to delete at a set time.
type TelegramExpiry struct {
	Chat    int64 `json:"chat"`
	Message int64 `json:"message"`
	At      int64 `json:"at"` // unix seconds
}

// TelegramChat is one paired chat.
type TelegramChat struct {
	ID   int64  `json:"id"`
	Name string `json:"name,omitempty"`
	// Type is Telegram's chat type as recorded at pairing (private, group, supergroup, channel); empty
	// for chats paired before it was recorded. A channel and a group both have negative ids, and only a
	// channel's subscribers can press its buttons without being in it, so a channel stays alerts-only.
	Type string `json:"type,omitempty"`
	// Role: "owner" (everything, confirms changes), "viewer" (read-only + alerts), "alerts" (a
	// group or channel that only receives alerts).
	Role string `json:"role"`
	// Lang overrides the language picked from the Telegram client ("en", "ru", "uk"); empty = auto.
	Lang     string `json:"lang,omitempty"`
	PairedAt int64  `json:"paired_at,omitempty"` // unix seconds
	// AlertsOff lists the alert kinds this chat switched off for itself, from the bot's /alerts. A
	// kind in Telegram.AlertsOff (the panel's switches) is off for every chat regardless.
	AlertsOff []string `json:"alerts_off,omitempty"`
}

// Telegram chat roles.
const (
	TelegramOwner  = "owner"
	TelegramViewer = "viewer"
	TelegramAlerts = "alerts"
)

var validClock = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// Validate checks the Telegram block. An empty block is valid (the bot is off).
func (t Telegram) Validate() error {
	if t.Enabled && strings.TrimSpace(t.Token) == "" {
		return errors.New("telegram: a bot token is required to enable the bot")
	}
	if t.Token != "" && t.Token != RedactedMark && !validBotToken(t.Token) {
		return errors.New("telegram: the token should look like 123456789:AA... (copy it from @BotFather)")
	}
	// A prefix alone let "https://" through: the bot then switched on and failed every request with
	// "no Host in request URL".
	if t.APIBase != "" && !isHTTPURLWithHost(t.APIBase) {
		return fmt.Errorf("telegram: the Bot API server %q must be a full address such as https://api.example.com", t.APIBase)
	}
	if (t.QuietFrom == "") != (t.QuietTo == "") {
		return errors.New("telegram: quiet hours need both a start and an end")
	}
	for _, v := range []string{t.QuietFrom, t.QuietTo, t.Digest} {
		if v != "" && !validClock.MatchString(v) {
			return fmt.Errorf("telegram: %q is not a time of day (HH:MM)", v)
		}
	}
	if t.Control != "" && t.Control != TelegramBasic {
		return fmt.Errorf("telegram: unknown control level %q", t.Control)
	}
	seen := map[int64]bool{}
	for _, c := range t.Chats {
		if c.ID == 0 {
			return errors.New("telegram: a paired chat has no id")
		}
		if seen[c.ID] {
			return fmt.Errorf("telegram: chat %d is paired twice", c.ID)
		}
		seen[c.ID] = true
		switch c.Role {
		case TelegramOwner, TelegramViewer, TelegramAlerts:
		default:
			return fmt.Errorf("telegram: chat %d has an unknown role %q", c.ID, c.Role)
		}
	}
	return nil
}

// botTokenShape is the shape @BotFather issues: a numeric bot id, a colon, and a secret of URL-safe
// characters. The token goes into a URL path, so anything else is refused outright.
var botTokenShape = regexp.MustCompile(`^[0-9]{3,20}:[A-Za-z0-9_-]{20,100}$`)

func validBotToken(s string) bool { return botTokenShape.MatchString(s) }

// FeatureConfig is the per-plugin state in Config.Features: whether the optional module is
// installed (Enabled) + an opaque per-module Settings blob the module owns (so the config package
// stays decoupled from each module's schema). Enabled is toggled via PUT /api/features/{id}.
type FeatureConfig struct {
	Enabled  bool            `json:"enabled"`
	Settings json.RawMessage `json:"settings,omitempty"`
}

// Throughput configures interface-bound download measurements. Zero values use the defaults in
// Default; scheduled measurements are opt-in because every sample spends the parent's traffic.
type Throughput struct {
	Scheduled      bool  `json:"scheduled"`
	ScheduleHours  int   `json:"schedule_hours,omitempty"`   // 0 = 6; never below 6
	MaxBytes       int64 `json:"max_bytes,omitempty"`        // 0 = 100000000
	MaxDurationSec int   `json:"max_duration_sec,omitempty"` // 0 = 20
	// CoreMaxBytes caps a measurement through the proxy core (a connection without a kernel link,
	// OpenWrt): both ends and the TLS of the download run on the router there, so it is held lower
	// than MaxBytes. CoreMinFreeMB: below this MemAvailable such a measurement does not start.
	CoreMaxBytes    int64    `json:"core_max_bytes,omitempty"`    // 0 = 25000000
	CoreMinFreeMB   int64    `json:"core_min_free_mb,omitempty"`  // 0 = 48
	MonthlyBudgetMB int64    `json:"monthly_budget_mb,omitempty"` // 0 = 3072
	WANIdleKbps     int64    `json:"wan_idle_kbps,omitempty"`     // 0 = 1024, five-minute RX+TX average
	Sources         []string `json:"sources,omitempty"`           // empty = Cloudflare, OVH, Hetzner, Google
	CustomURL       string   `json:"custom_url,omitempty"`        // tried before Sources when set
	TelegramChannel string   `json:"telegram_channel,omitempty"`  // public /s/ page for media lists
}

// PanelTLS is the panel's HTTPS: the certificate it serves and, optionally, a port of its own. Either
// the operator keeps the certificate current (Cert and Key: files a renewal writes over, picked up
// without a restart) or WayHop obtains and renews it itself (ACME).
type PanelTLS struct {
	// Listen adds an HTTPS-only port, e.g. ":8443". Empty: the panel's own port answers TLS beside
	// plain HTTP, and no other port is opened.
	Listen string `json:"listen,omitempty"`
	Cert   string `json:"cert,omitempty"` // absolute path of the certificate chain (fullchain.pem)
	Key    string `json:"key,omitempty"`  // absolute path of its private key
	// ACME has WayHop obtain and renew a Let's Encrypt certificate itself, through a DNS record
	// (DNS-01), so the router needs no port open to the internet. Cert and Key stay empty then: the
	// files are WayHop's own.
	ACME *PanelACME `json:"acme,omitempty"`
}

// PanelACME is where the certificate's name lives and how WayHop may change its DNS records.
type PanelACME struct {
	Provider string `json:"provider"` // PanelACMEDuckDNS or PanelACMEService
	// Domain is the panel's public name, e.g. myhome.duckdns.org; for the name service the router's
	// "<label>.<zone>", whose certificate is the wildcard under it.
	Domain string `json:"domain"`
	// Token is the provider's API token; for the name service the router's Ed25519 key (a base64url
	// seed). RedactedMark in exports.
	Token string `json:"token"`
	// Service is the name service's address (https://host, no path), for PanelACMEService only.
	Service string `json:"service,omitempty"`
	// PublishLAN also points the public name at the router's LAN address, for devices that do not ask
	// the router's DNS (Android's Private DNS, a browser's own DNS over HTTPS). Off: only the router's
	// own DNS answers the name, and the LAN address is not published.
	PublishLAN bool `json:"publish_lan,omitempty"`
}

// PanelACMEDuckDNS is the DuckDNS provider: a free name under duckdns.org whose TXT record its API sets.
const PanelACMEDuckDNS = "duckdns"

// PanelACMEService is the project's name service (nameservice/): a label issued to the router's key,
// names for its LAN addresses under it, and a wildcard certificate.
const PanelACMEService = "service"

var (
	duckDNSDomainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+duckdns\.org$`)
	duckDNSTokenRe  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// A label the service issued, under a zone of at least two labels.
	serviceDomainRe = regexp.MustCompile(`^[a-z2-7]{12}(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){2,}$`)
	serviceSeedRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	serviceURLRe    = regexp.MustCompile(`^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?/?$`)
)

// Validate checks the provider, the name and the token's shape; the token itself is never echoed.
func (a *PanelACME) Validate() error {
	switch a.Provider {
	case PanelACMEDuckDNS:
	case PanelACMEService:
		if len(a.Domain) > 200 || !serviceDomainRe.MatchString(a.Domain) {
			return fmt.Errorf("panel_tls.acme.domain %q is not a name the name service issued", a.Domain)
		}
		if a.Token != RedactedMark && !serviceSeedRe.MatchString(a.Token) {
			return errors.New("panel_tls.acme.token is not a name service key (43 base64url characters)")
		}
		if !serviceURLRe.MatchString(a.Service) {
			return fmt.Errorf("panel_tls.acme.service %q must be an https address with no path", a.Service)
		}
		return nil
	default:
		return fmt.Errorf("panel_tls.acme.provider %q is not supported (%q or %q)", a.Provider, PanelACMEDuckDNS, PanelACMEService)
	}
	if a.Service != "" {
		return errors.New("panel_tls.acme.service is for the name service only")
	}
	if len(a.Domain) > 253 || !duckDNSDomainRe.MatchString(a.Domain) {
		return fmt.Errorf("panel_tls.acme.domain %q must be a name under duckdns.org, such as myhome.duckdns.org", a.Domain)
	}
	if a.Token != RedactedMark && !duckDNSTokenRe.MatchString(a.Token) {
		return errors.New("panel_tls.acme.token is not a DuckDNS token (36 characters, as shown on duckdns.org)")
	}
	return nil
}

// Validate checks the shape: the files themselves are read at start, where a missing or bad one
// leaves the panel on plain HTTP with a log line rather than refusing every Settings save.
func (t *PanelTLS) Validate(c *Config) error {
	if err := t.validateListen(c); err != nil {
		return err
	}
	if t.ACME != nil {
		if t.Cert != "" || t.Key != "" {
			return errors.New("panel_tls: cert and key are WayHop's own with acme: leave them empty")
		}
		return t.ACME.Validate()
	}
	for _, f := range []struct{ name, path string }{{"cert", t.Cert}, {"key", t.Key}} {
		if !strings.HasPrefix(f.path, "/") || strings.ContainsAny(f.path, "\n\r\x00") {
			return fmt.Errorf("panel_tls.%s %q must be an absolute path", f.name, f.path)
		}
	}
	return nil
}

func (t *PanelTLS) validateListen(c *Config) error {
	if t.Listen == "" {
		return nil
	}
	if !validHostPort(t.Listen) {
		return fmt.Errorf("panel_tls.listen %q must be host:port (e.g. \":8443\")", t.Listen)
	}
	_, port, _ := net.SplitHostPort(t.Listen)
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("panel_tls.listen %q needs a port 1-65535", t.Listen)
	}
	if p == c.Ports.UI {
		return fmt.Errorf("panel_tls.listen port %d is the panel's own port, which answers HTTPS already: leave listen empty", p)
	}
	if c.Clash.Controller != "" {
		if _, cp, err := net.SplitHostPort(c.Clash.Controller); err == nil && cp == port {
			return fmt.Errorf("panel_tls.listen port %d is used by the clash controller (%s)", p, c.Clash.Controller)
		}
	}
	return nil
}

// Config is the full daemon configuration, persisted as JSON.
type Config struct {
	Listen      string `json:"listen"`                    // UI bind address, e.g. :8088
	DataDir     string `json:"data_dir"`                  // runtime state directory
	Demo        bool   `json:"demo"`                      // synthesize traffic when sing-box is absent
	Gateway     bool   `json:"gateway"`                   // TUN gateway mode: capture LAN traffic via a tun inbound + auto_route (vs the default mixed-proxy-only parallel mode)
	GatewayMTU  int    `json:"gateway_mtu,omitempty"`     // TUN device MTU when gateway=true (0 → 1500). Lower it (e.g. 1280) if large packets stall over a tunnel exit.
	GatewayAddr string `json:"gateway_address,omitempty"` // TUN host address/CIDR when gateway=true ("" → 172.31.3.1/30); not the LAN subnet (auto_route excludes it).
	// RoutingMode selects the routing architecture (see docs/ARCHITECTURE_NATIVE_FIRST.md (development repository)):
	//   "" (default) → derive from Gateway (back-compat); "tun" → all traffic via the sing-box TUN;
	//   "hybrid" → capture-all TUN + kernel PBR for IP/CIDR carve-outs (general traffic still
	//   transits the userspace TUN — domain carve-outs work but throughput is CPU-bound);
	//   "fast" → like hybrid BUT with NO capture-all TUN: general traffic stays on the kernel
	//   fast-path (no userspace tax → near-line-rate), only IP/CIDR carve-outs are kernel-PBR'd
	//   (TG-calls/VoWiFi etc.); domain carve-outs are INACTIVE for LAN traffic in this mode
	//   (no TUN to sniff them) — a Phase-2 DNS→nftset bridge would restore them. flow_offloading
	//   is left as-is in Phase 1 (Phase 1b enables HW offload with carve-out-mark exclusion);
	//   "mixed" → no TUN, sing-box mixed-proxy only (no kernel PBR).
	RoutingMode string `json:"routing_mode,omitempty"`
	// Offload enables Phase-1b kernel flow-offload for GENERAL traffic in "fast" mode (a
	// no-op in other modes): "" / "off" (default) → none; "sw" → software flowtable; "hw"
	// → also hardware PPE (`flags offload`). Carve-out flows (TG-calls/VoWiFi/RU — any
	// owned fwmark) are EXCLUDED so their per-packet PBR, and the UDP calls it carries,
	// keep working (see docs/ARCHITECTURE_NATIVE_FIRST.md (development repository) "Phase 1a/1b"). Deploy-gated —
	// validate TG/VoWiFi survive before relying on it.
	Offload string `json:"offload,omitempty"`
	// FastDNSEnforce is the fast DNS plane's DNS enforcement (routing mode "fast" on OpenWrt with a
	// list or rule that matches names): LAN DNS not addressed to the router is redirected to its
	// dnsmasq, and DoT (TCP 853) from the LAN is rejected, so no client resolves around the sets that
	// carry the lists' names. nil (absent) = on; false = off, which Review reports as a warning. DoH
	// cannot be closed by port; the resolver's canary blocks (use-application-dns.net, iCloud
	// Private Relay) remain the answer to it.
	FastDNSEnforce *bool `json:"fast_dns_enforce,omitempty"`
	// NativeResolver lets WayHop's own forwarder carry the profile's DNS plane (DoH, DoT, plain, each
	// bound to its detour's interface) so the DNS plane alone no longer keeps sing-box running on
	// KeeneticOS in routing mode "fast". It answers on the port the core's DNS inbound would
	// (ports.dns) when the plane serves clients. nil (absent) = on; false keeps the previous behaviour.
	NativeResolver *bool `json:"native_resolver,omitempty"`
	// KillSwitchBackstopMax caps the kill switch backstop's blackhole routes on KeeneticOS (static
	// CIDRs of kill-switched lists after aggregation, plus the addresses mirrored from their domain
	// sets). 0 = the default, 60000 (about 8 MB of kernel memory by estimate). Review refuses a plan
	// whose static part is larger and warns past 80%.
	KillSwitchBackstopMax int `json:"kill_switch_backstop_max,omitempty"`
	// KillSwitchBootHoldLift is how many seconds after a boot the netfilter.d hook lifts the broad
	// kill switch hold (every unlisted forwarded connection to a public address) when neither the
	// boot fill nor the daemon has put the kill-switched destinations into the backstop table. Those
	// destinations stay held either way. 0 = the default, 600; negative = never (strict: a daemon
	// that never starts keeps the LAN's unlisted traffic held). Takes effect at the next Apply.
	KillSwitchBootHoldLift int `json:"kill_switch_boot_hold_lift,omitempty"`
	// IgnoredDrift holds endpoint IDs the user has explicitly dismissed as "not a problem" — the
	// spec's "ignore this unmanaged object" drift action. A tunnel deliberately removed from the
	// router would otherwise be reported as missing on every refresh, forever, and a warning that
	// cannot be dismissed is one people learn to ignore wholesale.
	//
	// Stores IDs, never a suppress-everything flag: dismissing one stale tunnel must not blind the
	// user to the next one that disappears unexpectedly. omitempty, so a config that never used it
	// stays byte-identical.
	IgnoredDrift []string `json:"ignored_drift,omitempty"`
	// RuleSetDetour is the DEFAULT outbound remote routing-list rule-sets are DOWNLOADED through
	// (a per-list DownloadVia still wins). "" keeps the historical `direct` behaviour.
	//
	// Set this to a working tunnel/proxy tag on a CENSORED network: the rule-set sources (GitHub and
	// friends) are blocked on the raw WAN there, so a direct download either times out or returns a
	// block page that sing-box rejects as an "invalid rule-set file" — and because ANY failing
	// rule-set aborts the whole core at startup, that silently prevents sing-box from EVER running.
	// Not circular: the chosen outbound works independently of any rule-set.
	RuleSetDetour string `json:"rule_set_detour,omitempty"`
	// BlockQUIC rejects QUIC (UDP to port 443) on the connections the core sends through a tunnel, so
	// browsers and apps fall back to TCP (public issue #1: a router whose TCP goes through the redirect
	// and UDP through the TUN, where QUIC through the tunnel is slower or breaks). Traffic the core
	// routes direct keeps its QUIC. It is a core route rule (generator.Options.BlockQUIC): a plan that
	// runs no core has nothing to apply it to, and Review says so. false (absent) leaves the generated
	// config byte-identical.
	BlockQUIC bool `json:"block_quic,omitempty"`
	// CoreRestart restarts the proxy core on a schedule (competitor gap 12: Passwall2 and nikki offer
	// it): "HH:MM" daily in the router's local time, or "<N>h" every N hours (1-24); empty = never.
	// Opt-in, because a restart drops every connection the core carries; the watchdog already
	// restarts a core that crashes.
	CoreRestart string `json:"core_restart,omitempty"`
	// CoreOverride is the operator's change to the sing-box config WayHop generates (competitor gap
	// 11: nikki merges a mixin into its generated profile), as JSON text: an RFC 7396 merge patch plus
	// an optional "prepend" object whose arrays go in front of the generated outbounds, route.rules,
	// dns.rules and dns.servers. Applied last, at every generation; empty = the generated config as it
	// is. The format and its limits live in generator/override.go, which Validate parses it with, so
	// a malformed override is refused at save and never reaches Apply.
	CoreOverride string `json:"core_override,omitempty"`
	// NativeFirewallZone is the exact OpenWrt firewall zone used for WayHop-created native
	// interfaces. Empty means native create/manage is unavailable; WayHop never guesses a zone.
	NativeFirewallZone string `json:"native_firewall_zone,omitempty"`
	// OffloadDevices are the netdevs flow-offload attaches to (the WAN uplink + LAN bridge,
	// e.g. ["wan","br-lan"]); awg* tunnels are intentionally absent (carve-out traffic must
	// not be offloaded). Empty → offload is skipped (a future auto-probe will fill these
	// from the default route + br-lan).
	OffloadDevices []string   `json:"offload_devices,omitempty"`
	Throughput     Throughput `json:"throughput"`
	// ExperimentalHandoff hands addresses shared by a domain list and a stronger list to sing-box, which
	// routes them by name. Off by default: its return path is unproven on KeeneticOS; off, the stronger
	// list carries the shared addresses.
	ExperimentalHandoff bool         `json:"experimental_handoff,omitempty"`
	Ports               Ports        `json:"ports"`
	Clash               Clash        `json:"clash"`
	SingBox             SingBox      `json:"singbox"`
	Updater             Updater      `json:"updater"`
	FailSafe            FailSafe     `json:"failsafe"`
	Watchdog            Watchdog     `json:"watchdog"`
	Auth                Auth         `json:"auth,omitempty"`
	Subscription        Subscription `json:"subscription"`
	// MoreSubscriptions are the subscriptions after the first. The first stays in Subscription, where
	// a build before 0.6.6 reads it, so going back to one keeps that one working and drops only these.
	// HOT, written only by the subscription endpoints, like Subscription.
	MoreSubscriptions []Subscription `json:"more_subscriptions,omitempty"`
	Backup            Backup         `json:"backup,omitempty"`
	// Flash is the flash-wear protection tuning (read at start; a change takes a restart).
	Flash Flash `json:"flash,omitempty"`
	// PanelTLS serves the panel over HTTPS too, on a port of its own, from a certificate the operator
	// keeps current (acme.sh, certbot; docs/PANEL_HTTPS.md). The plain listener stays: the update
	// verifier, the installers and the init scripts reach the daemon on it. Hand-edited in
	// config.json and read at start, like Flash: the Settings page never sends it. nil = off.
	PanelTLS *PanelTLS `json:"panel_tls,omitempty"`
	// PanelTLSKept says a build that knows panel_tls wrote this file with one in it, and so has its copy
	// (paneltlskeep.go). Written by Save; not a setting.
	PanelTLSKept bool `json:"panel_tls_kept,omitempty"`
	// Telegram is the built-in bot. HOT and written only by /api/telegram/* and by pairing, so —
	// like Subscription — it is NOT copied by applyConfigFields.
	Telegram Telegram `json:"telegram,omitempty"`
	// TelegramBridge is the Telegram-over-WebSocket bridge (tgbridge.go). HOT and written only by
	// PUT /api/telegram-bridge, so - like Telegram - it is NOT copied by applyConfigFields.
	TelegramBridge TelegramBridge `json:"telegram_bridge,omitempty"`
	// DNSAutoFastest is the Encrypted DNS card's opt-in "switch the default resolver to the fastest one
	// once a day" (server/dnsauto.go). HOT and written only by PUT /api/dns/fast/auto and by a switch
	// it stages, so it is NOT copied by applyConfigFields. nil (absent) = off; the config stays
	// byte-identical until it is first used.
	DNSAutoFastest *DNSAutoFastest `json:"dns_auto_fastest,omitempty"`
	// RouteHints is the Routing page's "does not open directly" hints (server/routehints.go). HOT and
	// written only by /api/routehints/*, so it is NOT copied by applyConfigFields. nil = on, with no
	// site set aside: the config stays byte-identical until the operator first touches it. Replaced
	// whole on every change, never edited in place, because config() copies share it.
	RouteHints *RouteHints `json:"route_hints,omitempty"`
	// Warp is this router's Cloudflare WARP registration (server/warp.go), kept so that making the
	// connection again reads it back instead of registering one more account. HOT and written only by
	// /api/warp, so it is NOT copied by applyConfigFields. nil = never registered. Replaced whole.
	Warp *WarpAccount `json:"warp,omitempty"`
	// AllowedHosts lists EXTRA Host header values the panel will serve, on top of the ones this
	// router answers to by itself (its interface IPs, loopback, its OS hostname) — a DNS-rebinding
	// defense; see docs/SECURITY.md (development repository). Additive, so a wrong entry cannot lock the UI out: the LAN IP
	// keeps working. Set it for a custom name or a reverse proxy, e.g. ["wayhop.home"].
	AllowedHosts []string `json:"allowed_hosts,omitempty"`
	// AllowAnyHost disables the Host allow-list entirely. It re-opens DNS rebinding — any web page
	// can then rebind a name to the router and drive this unauthenticated API — so it exists only as
	// an explicit, recoverable escape hatch for a deployment the allow-list cannot express yet.
	// Never a default.
	AllowAnyHost bool `json:"allow_any_host,omitempty"`
	// TrustProxyHeaders allows the panel to be reached through a reverse proxy running on this router
	// (Keenetic's KeenDNS, an nginx in Entware). Off by default, and then every request such a proxy
	// forwards is refused: KeenDNS publishes the panel on the internet, which the operator turns on
	// from the local network. On, a loopback request's client is the address its proxy appended last
	// to X-Forwarded-For, so failed sign-ins count per visitor rather than for all of them at once.
	// A request from a proxy is never the router itself, set or not (server/proxyhdr.go).
	TrustProxyHeaders bool `json:"trust_proxy_headers,omitempty"`
	// Features holds per-plugin (optional-module) state: whether each module is installed (enabled)
	// + an opaque per-module settings blob it owns. Toggled via PUT /api/features/{id} — a HOT field
	// (no restart) — so, like Subscription, it is NOT copied by applyConfigFields.
	Features map[string]FeatureConfig `json:"features,omitempty"`

	path string // source file, used by Save()
	// flags remembers what the -demo and -listen flags replaced at start, so Save writes the file's
	// own values back instead of the flags' (see OverrideDemo, OverrideListen).
	flags runtimeFlags
}

// FastDNSEnforceOn reports the effective fast_dns_enforce: on unless set to false.
func (c Config) FastDNSEnforceOn() bool { return c.FastDNSEnforce == nil || *c.FastDNSEnforce }

// NativeResolverOn reports the effective native_resolver: on unless set to false.
func (c Config) NativeResolverOn() bool { return c.NativeResolver == nil || *c.NativeResolver }

// Path is the file this config was loaded from ("" for one built in memory). The update supervisor
// keeps its records beside it, on the same flash that survives a reboot.
func (c *Config) Path() string {
	if c == nil {
		return ""
	}
	return c.path
}

// Default returns a Config with router-friendly defaults.
func Default() *Config {
	return &Config{
		Listen:  ":8088",
		DataDir: "/opt/var/wayhop",
		Demo:    false,
		Throughput: Throughput{ScheduleHours: 6, MaxBytes: 100_000_000, MaxDurationSec: 20,
			MonthlyBudgetMB: 3072, WANIdleKbps: 1024, TelegramChannel: "https://t.me/s/telegram"},
		Ports:    Ports{UI: 8088, Clash: 9090, DNS: 5353, Mixed: 7890},
		Clash:    Clash{Controller: "127.0.0.1:9090", Secret: ""},
		SingBox:  SingBox{Bin: "/opt/sbin/sing-box", Config: "/opt/etc/wayhop/singbox.json"},
		Updater:  Updater{Arch: "", Mirrors: []string{"", "https://ghproxy.net/"}},
		FailSafe: FailSafe{Target: "1.1.1.1", AutoReboot: false},
	}
}

// DefaultAt is Default with the paths of the system whose config.json is at path. Default names Entware's
// (/opt), and OpenWrt has none of those: a config.json lost to a power cut came back naming a sing-box, a
// core configuration and a data directory that router never had, and no Apply went through any more.
func DefaultAt(path string) *Config {
	c := Default()
	if dir := filepath.ToSlash(filepath.Dir(path)); strings.HasPrefix(dir, "/etc/") {
		c.DataDir = "/var/lib/wayhop"
		c.SingBox = SingBox{Bin: "/usr/bin/sing-box", Config: dir + "/singbox.json"}
	}
	return c
}

// Load reads config from path, creating it with defaults if it does not exist.
func Load(path string) (*Config, error) {
	c := DefaultAt(path)
	c.path = path
	// A temp a crash left between Save's create and rename (panel credentials, the bot token) would
	// otherwise stay for good; nothing saves the config before Load returns.
	atomicfile.RemoveStale(path)

	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	// Missing on a new router; missing, empty or damaged after a power cut or an edit by hand: the copy of
	// the last good one takes its place, or the defaults where nothing is lost by them (keepgood.go).
	if d := salvage.Parse(data, err, c); d != nil {
		return loadHurt(path, d)
	}
	if d := unstartable(c, data); d != nil {
		if good, _ := fromGood(path); good != nil && unstartable(good, nil) == nil {
			return loadHurt(path, d)
		}
	}
	c.path = path
	c.keepGood(data)
	c.takeBackPanelTLS()
	// Warn (don't fail) on a config that looks unstartable: a tolerated-but-odd
	// file must never brick boot, but surfacing the problem in the log lets the
	// operator fix it in Settings instead of debugging a silent failure later.
	if verr := c.Validate(); verr != nil {
		log.Printf("wayhop: config %s has problems (using it anyway; fix in Settings): %v", path, verr)
	}
	return c, nil
}

// runtimeFlags are the values a start flag replaced, kept to write back to disk.
type runtimeFlags struct {
	demo       bool   // -demo was given
	diskDemo   bool   // demo as config.json had it
	listen     bool   // -listen was given
	flagListen string // the -listen value
	diskListen string // listen as config.json had it
}

// OverrideDemo turns demo on for this process only, as the -demo flag does: the running config says
// demo, config.json keeps what it had, and no save turns demo off while the process runs.
func (c *Config) OverrideDemo() {
	if !c.flags.demo {
		c.flags.demo, c.flags.diskDemo = true, c.Demo
	}
	c.Demo = true
}

// DemoFromFlag reports whether demo is on because the process was started with -demo.
func (c *Config) DemoFromFlag() bool { return c.flags.demo }

// OverrideListen sets the listen address for this process only, as the -listen flag does.
func (c *Config) OverrideListen(listen string) {
	if !c.flags.listen {
		c.flags.listen, c.flags.diskListen = true, c.Listen
	}
	c.flags.flagListen = listen
	c.Listen = listen
}

// onDisk is c as config.json should hold it: a value a start flag set is written as the file had it.
// A demo still on is the flag's; turned off (a reset, the Demo switch) it is the operator's and is
// written. A listen whose host is still the flag's is the flag's: the file keeps its own host, with
// the port the save chose (the UI port, see the Settings save); a listen on another host is written.
func (c *Config) onDisk() *Config {
	if !c.flags.demo && !c.flags.listen {
		return c
	}
	d := *c
	if c.flags.demo && d.Demo {
		d.Demo = c.flags.diskDemo
	}
	if c.flags.listen {
		fh, _, ferr := net.SplitHostPort(c.flags.flagListen)
		h, port, err := net.SplitHostPort(d.Listen)
		if d.Listen == c.flags.flagListen {
			d.Listen = c.flags.diskListen
		} else if ferr == nil && err == nil && h == fh {
			dh, _, derr := net.SplitHostPort(c.flags.diskListen)
			if derr != nil {
				dh = ""
			}
			d.Listen = net.JoinHostPort(dh, port)
		}
	}
	return &d
}

// Save writes the config atomically + durably (temp file, fsync, rename), mode 0600. Values a start
// flag set are written as config.json had them (onDisk), and demo stays on in memory while -demo
// runs, whatever the save carried.
func (c *Config) Save() error {
	if c.path == "" {
		return errors.New("config has no path")
	}
	if c.flags.demo {
		defer func() { c.Demo = true }()
	}
	c.PanelTLSKept = c.PanelTLS != nil
	data, err := json.MarshalIndent(c.onDisk(), "", "  ")
	if err != nil {
		return err
	}
	if err := atomicfile.Write(c.path, data, 0o600); err != nil {
		return err
	}
	c.keepGood(data)
	c.keepPanelTLS()
	return nil
}

// NativeFirewallZoneValid reports a native_firewall_zone Validate accepts; empty is one.
func (c *Config) NativeFirewallZoneValid() bool {
	return c.NativeFirewallZone == "" || validZoneName.MatchString(c.NativeFirewallZone)
}

// RoutingModeKnown reports a routing_mode Validate accepts.
func (c *Config) RoutingModeKnown() bool { return validRoutingModes[c.RoutingMode] }

// validRoutingModes / validOffloads are the accepted enum values (see the
// RoutingMode / Offload field docs). Empty means "unset/default" and is allowed.
var (
	validRoutingModes = map[string]bool{"": true, "tun": true, "hybrid": true, "fast": true, "mixed": true}
	validOffloads     = map[string]bool{"": true, "off": true, "sw": true, "hw": true, "auto": true}
	// validIfaceName matches a real Linux netdev name: leading alnum then alnum/dot/underscore/
	// hyphen, 1-15 chars (IFNAMSIZ-1). OffloadDevices are rendered UNQUOTED into the root nft
	// ruleset (`devices = { … }` fed to `nft -f -`), so a name carrying nft/shell metacharacters
	// must be rejected here — not only defended at the render sink. See internal/pbr.
	validIfaceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)
	validZoneName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
)

// Validate checks the config for self-consistency and obviously-unstartable
// values. It is PERMISSIVE on empty optional fields (empty == unset/default), so
// a minimal config is always valid. Two callers: Load() logs the result as a
// warning (a tolerated file must never brick boot) and the Settings PUT/import
// handlers fail closed (the UI must not persist a config that would not start).
func (c *Config) Validate() error {
	if c.Listen == "" {
		return errors.New("listen address is required")
	}
	if err := c.Ports.Validate(); err != nil {
		return err
	}
	if !validHostPort(c.Listen) {
		return fmt.Errorf("listen %q must be host:port (e.g. \":8088\")", c.Listen)
	}
	if c.Clash.Controller != "" && !validHostPort(c.Clash.Controller) {
		return fmt.Errorf("clash controller %q must be host:port", c.Clash.Controller)
	}
	// The controller is where WayHop talks to the core's Clash API. On the panel's own port it would
	// point at the panel (or the core could not bind it): the Settings page refuses that port for the
	// panel too, and this is the authority it mirrors.
	if c.Clash.Controller != "" {
		if _, port, err := net.SplitHostPort(c.Clash.Controller); err == nil {
			if p, err := strconv.Atoi(port); err == nil && p == c.Ports.UI {
				return fmt.Errorf("ports.ui %d is already used by the clash controller (%s)", p, c.Clash.Controller)
			}
		}
	}
	if c.PanelTLS != nil {
		if err := c.PanelTLS.Validate(c); err != nil {
			return err
		}
	}
	if _, _, _, err := ParseCoreRestart(c.CoreRestart); err != nil {
		return err
	}
	if _, err := generator.ParseCoreOverride(c.CoreOverride); err != nil {
		return err
	}
	if !c.RoutingModeKnown() {
		return fmt.Errorf("routing_mode %q must be one of tun, hybrid, fast, mixed (or empty for auto)", c.RoutingMode)
	}
	if !validOffloads[c.Offload] {
		return fmt.Errorf("offload %q must be one of auto, off, sw, hw (or empty)", c.Offload)
	}
	if !c.NativeFirewallZoneValid() {
		return fmt.Errorf("native_firewall_zone %q must contain only letters, digits, _ or - (1-32 chars)", c.NativeFirewallZone)
	}
	for _, d := range c.OffloadDevices {
		if !validIfaceName.MatchString(d) {
			return fmt.Errorf("offload_devices entry %q must be a valid interface name (letters, digits, . _ -, 1-15 chars)", d)
		}
	}
	t := c.Throughput
	if t.ScheduleHours != 0 && (t.ScheduleHours < 6 || t.ScheduleHours > 24*30) {
		return errors.New("throughput schedule_hours must be 0 or 6-720")
	}
	if t.MaxBytes != 0 && (t.MaxBytes < 1_000_000 || t.MaxBytes > 1_000_000_000) {
		return errors.New("throughput max_bytes must be 0 or 1000000-1000000000")
	}
	if t.CoreMaxBytes != 0 && (t.CoreMaxBytes < 1_000_000 || t.CoreMaxBytes > 1_000_000_000) {
		return errors.New("throughput core_max_bytes must be 0 or 1000000-1000000000")
	}
	if t.CoreMinFreeMB < 0 || t.CoreMinFreeMB > 4096 {
		return errors.New("throughput core_min_free_mb must be 0-4096")
	}
	if t.MaxDurationSec != 0 && (t.MaxDurationSec < 5 || t.MaxDurationSec > 120) {
		return errors.New("throughput max_duration_sec must be 0 or 5-120")
	}
	if t.MonthlyBudgetMB < 0 || t.MonthlyBudgetMB > 10_000_000 || t.WANIdleKbps < 0 || t.WANIdleKbps > 10_000_000 {
		return errors.New("throughput budget and WAN idle threshold are out of range")
	}
	if len(t.Sources) > 8 {
		return errors.New("throughput accepts at most 8 sources")
	}
	for _, raw := range append(append([]string(nil), t.Sources...), t.CustomURL, t.TelegramChannel) {
		if raw == "" {
			continue
		}
		u, err := url.ParseRequestURI(raw)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" || len(raw) > 2048 {
			return fmt.Errorf("throughput source %q must be an http(s) URL without credentials or a fragment", raw)
		}
	}
	if c.GatewayMTU != 0 && (c.GatewayMTU < 576 || c.GatewayMTU > 9000) {
		return fmt.Errorf("gateway_mtu %d is out of range (576-9000, or 0 for default)", c.GatewayMTU)
	}
	if c.GatewayAddr != "" {
		if _, _, err := net.ParseCIDR(c.GatewayAddr); err != nil {
			return fmt.Errorf("gateway_address %q must be a CIDR (e.g. 172.31.3.1/30)", c.GatewayAddr)
		}
	}
	if c.Watchdog.NotifyURL != "" && !isHTTPURL(c.Watchdog.NotifyURL) {
		return fmt.Errorf("watchdog notify_url %q must start with http:// or https://", c.Watchdog.NotifyURL)
	}
	if err := c.Telegram.Validate(); err != nil {
		return err
	}
	if err := c.TelegramBridge.Validate(); err != nil {
		return err
	}
	if err := c.TelegramBridgePortConflict(); err != nil {
		return err
	}
	for _, h := range c.AllowedHosts {
		// Reject an entry with no HOST part (blank, or port-only like ":8088", or bare "[]"): it
		// normalizes to empty in hostAllowGuard, and a list of only such entries would otherwise
		// silently disable the DNS-rebinding host allow-list. Mirrors middleware.normalizeHost.
		ht := strings.TrimSpace(h)
		if host, _, err := net.SplitHostPort(ht); err == nil {
			ht = host
		}
		if strings.Trim(ht, "[]") == "" {
			return fmt.Errorf("allowed_hosts entry %q has no host (a port-only or empty entry would disable the host allow-list)", h)
		}
	}
	return nil
}

// Validate checks the reserved port block: each in range (1-65535) and all
// distinct (the daemon binds all four, so a clash would fail at startup).
func (p Ports) Validate() error {
	named := []struct {
		name string
		v    int
	}{{"ui", p.UI}, {"clash", p.Clash}, {"dns", p.DNS}, {"mixed", p.Mixed}}
	seen := map[int]string{}
	for _, pp := range named {
		if pp.v < 1 || pp.v > 65535 {
			return fmt.Errorf("port %s=%d is out of range (1-65535)", pp.name, pp.v)
		}
		if other, ok := seen[pp.v]; ok {
			return fmt.Errorf("ports %s and %s cannot both be %d", pp.name, other, pp.v)
		}
		seen[pp.v] = pp.name
	}
	return nil
}

// RedactedMark replaces secret values in an exported/displayed config. The import
// path treats a field still equal to this sentinel as "leave the current secret
// unchanged", so a redacted backup round-trips without wiping credentials.
const RedactedMark = "***"

// Redacted returns a copy with secrets masked — the clash secret, the
// subscription URL and the watchdog webhook URL (both of which commonly embed a
// per-account token) — for a backup that is safe to share.
// Empty secrets stay empty. Round-trips safely: the import path never copies the
// Subscription block, so a re-imported "***" URL is ignored, not persisted; of that block it
// restores only the two HWIDs, and keeps the current one for "***".
func (c Config) Redacted() Config {
	if c.Clash.Secret != "" {
		c.Clash.Secret = RedactedMark
	}
	if c.Subscription.URL != "" {
		c.Subscription.URL = RedactedMark
	}
	// The HWID is no credential on its own, but with the URL it is the device slot the provider
	// counts, and a shared file should not let someone else present this router.
	if c.Subscription.HWID != "" {
		c.Subscription.HWID = RedactedMark
	}
	if c.Subscription.GeneratedHWID != "" {
		c.Subscription.GeneratedHWID = RedactedMark
	}
	if len(c.MoreSubscriptions) > 0 {
		more := make([]Subscription, len(c.MoreSubscriptions))
		copy(more, c.MoreSubscriptions)
		for i := range more {
			for _, f := range []*string{&more[i].URL, &more[i].HWID, &more[i].GeneratedHWID} {
				if *f != "" {
					*f = RedactedMark
				}
			}
		}
		c.MoreSubscriptions = more
	}
	if c.Watchdog.NotifyURL != "" {
		c.Watchdog.NotifyURL = RedactedMark
	}
	// The speed test's own files: a private link carries its key in the query or in the path, and which
	// part of a path is one cannot be told, so only an address without a path stays (as for mirrors).
	if u := c.Throughput.CustomURL; u != "" && !publicMirrorOrigin(u) {
		c.Throughput.CustomURL = RedactedMark
	}
	c.Throughput.Sources = slices.Clone(c.Throughput.Sources)
	for i, u := range c.Throughput.Sources {
		if u != "" && !publicMirrorOrigin(u) {
			c.Throughput.Sources[i] = RedactedMark
		}
	}
	c.Updater.Mirrors = redactMirrors(c.Updater.Mirrors)
	if c.Auth.PasswordHash != "" {
		c.Auth.PasswordHash = RedactedMark
	}
	if c.Warp != nil {
		w := *c.Warp
		w.Token, w.PrivateKey = RedactedMark, RedactedMark
		c.Warp = &w
	}
	if len(c.Auth.Tokens) > 0 {
		tokens := append([]APIToken(nil), c.Auth.Tokens...)
		for i := range tokens {
			tokens[i].Hash = RedactedMark
		}
		c.Auth.Tokens = tokens
	}
	// Whole, not field by field: an override's prepended outbound carries a server's password or
	// UUID under whatever key its protocol uses. The import path keeps the current override for the
	// mark, like the other secrets.
	if c.CoreOverride != "" {
		c.CoreOverride = RedactedMark
	}
	c.Telegram = c.Telegram.Redacted()
	c.TelegramBridge = c.TelegramBridge.Redacted()
	if c.PanelTLS != nil && c.PanelTLS.ACME != nil {
		t, a := *c.PanelTLS, *c.PanelTLS.ACME
		if a.Token != "" {
			a.Token = RedactedMark
		}
		t.ACME = &a
		c.PanelTLS = &t
	}
	return c
}

// redactMirrors returns a copy of the mirror prefixes that keeps the scheme and host and masks the
// rest, because a prefix is operator-supplied and may carry a token in its userinfo, path or query.
// A bare origin (scheme, host, optional port, no path beyond "/", no userinfo, query or fragment)
// carries nothing secret and is kept as is (U-F2): masking "https://ghproxy.net/" made a no-secrets
// backup unable to restore the mirror list at all. The "" entry (direct download) is kept. The slice
// is never aliased.
func redactMirrors(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	for i, m := range in {
		out[i] = m
		if m == "" {
			continue
		}
		if publicMirrorOrigin(m) {
			continue
		}
		if u, err := url.Parse(strings.TrimSpace(m)); err == nil && u.Host != "" {
			out[i] = u.Scheme + "://" + u.Hostname() + "/" + RedactedMark
		} else {
			out[i] = RedactedMark
		}
	}
	return out
}

// publicMirrorOrigin reports a mirror prefix that is only an http(s) origin: nothing in it can be a
// credential, so a redacted export keeps it.
func publicMirrorOrigin(m string) bool {
	u, err := url.Parse(m)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.RawFragment == "" &&
		(u.Path == "" || u.Path == "/") && u.Opaque == ""
}

// MirrorsRedacted reports whether a mirror list carries the redaction mark, that is, came from a
// redacted export and holds no usable prefixes.
func MirrorsRedacted(mirrors []string) bool {
	for _, m := range mirrors {
		if strings.Contains(m, RedactedMark) {
			return true
		}
	}
	return false
}

// Redacted returns a copy with the bot token masked. The chat list is copied, not aliased.
func (t Telegram) Redacted() Telegram {
	t = t.Clone()
	if t.Token != "" {
		t.Token = RedactedMark
	}
	if t.PINHash != "" {
		t.PINHash = RedactedMark
	}
	// A relay's sign-in in the Bot API server's address is a credential too, and so is a path only its
	// users know: a no-secrets backup carried "https://user:password@relay.example/secret" while it
	// masked the token beside it. The host stays, so the file still says which relay; an import never
	// applies the Telegram block.
	if t.APIBase != "" && !publicMirrorOrigin(t.APIBase) {
		t.APIBase = redactRelay(t.APIBase)
	}
	return t
}

// redactRelay keeps an address's scheme and host and marks the sign-in and the path it had.
func redactRelay(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return RedactedMark
	}
	out := u.Scheme + "://"
	if u.User != nil {
		out += RedactedMark + "@"
	}
	out += u.Host
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		out += "/" + RedactedMark
	}
	return out
}

// Clone returns a copy that shares no slice with t, down to each chat's own alert switches: a
// copy edited in place must never change the settings it was taken from.
func (t Telegram) Clone() Telegram {
	t.Chats = append([]TelegramChat(nil), t.Chats...)
	for i := range t.Chats {
		t.Chats[i].AlertsOff = append([]string(nil), t.Chats[i].AlertsOff...)
	}
	t.AlertsOff = append([]string(nil), t.AlertsOff...)
	t.StaleMenus = append([]int64(nil), t.StaleMenus...)
	t.Expire = append([]TelegramExpiry(nil), t.Expire...)
	return t
}

// validHostPort reports whether s is "host:port" / ":port" with a port in
// 1-65535 (host may be empty for a bind-any address).
func validHostPort(s string) bool {
	_, port, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(port)
	return err == nil && p >= 1 && p <= 65535
}

func isHTTPURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// BadAllowedHost is the first of entries that cannot match a Host header: one that is not a host
// name, an IP address, or either with a :port (a space, a scheme, a path, a "*"), or "" when there is
// none. Asked by the Settings write for the entries it adds, not by Validate, so a config.json that
// already holds such an entry still loads and saves.
func BadAllowedHost(entries []string) string {
	for _, h := range entries {
		ht := strings.TrimSpace(h)
		if ht == "" {
			continue
		}
		if host, port, err := net.SplitHostPort(ht); err == nil {
			if p, perr := strconv.Atoi(port); perr != nil || p < 1 || p > 65535 {
				return h
			}
			ht = host
		} else if strings.HasPrefix(ht, "[") {
			ht = strings.TrimSuffix(strings.TrimPrefix(ht, "["), "]")
		}
		if net.ParseIP(ht) != nil {
			continue
		}
		name := strings.TrimSuffix(ht, ".")
		if name == "" || len(name) > 253 {
			return h
		}
		for _, l := range strings.Split(name, ".") {
			if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
				return h
			}
			for _, r := range l {
				if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' {
					return h
				}
			}
		}
	}
	return ""
}

// HTTPURLWithHost is isHTTPURLWithHost for the Settings write, which asks it of a changed webhook.
func HTTPURLWithHost(s string) bool { return isHTTPURLWithHost(s) }

// isHTTPURLWithHost is isHTTPURL for an address that is dialed as given: it must parse and name a
// host, and hold no whitespace.
func isHTTPURLWithHost(s string) bool {
	if !isHTTPURL(s) || strings.IndexFunc(s, unicode.IsSpace) >= 0 {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Hostname() != ""
}

// twoDigits reports whether s is one or two ASCII digits.
func twoDigits(s string) bool {
	if len(s) < 1 || len(s) > 2 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ParseCoreRestart reads CoreRestart: a daily time (hour, minute) or an interval (every). All zero
// with no error means no schedule.
func ParseCoreRestart(v string) (hour, minute int, every time.Duration, err error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, 0, 0, nil
	}
	// Digits only, at most two, as the panel's check accepts: strconv.Atoi alone also took "+6", "-0"
	// and "007", so the API stored schedules the Settings page would refuse to show as valid.
	if n, ok := strings.CutSuffix(v, "h"); ok {
		h, perr := strconv.Atoi(n)
		if perr != nil || !twoDigits(n) || h < 1 || h > 24 {
			return 0, 0, 0, fmt.Errorf("core_restart %q: an interval is 1h to 24h", v)
		}
		return 0, 0, time.Duration(h) * time.Hour, nil
	}
	hh, mm, ok := strings.Cut(v, ":")
	h, herr := strconv.Atoi(hh)
	m, merr := strconv.Atoi(mm)
	if !ok || herr != nil || merr != nil || !twoDigits(hh) || len(mm) != 2 || !twoDigits(mm) || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0, 0, fmt.Errorf("core_restart %q must be HH:MM (daily, router time) or <N>h (every N hours)", v)
	}
	return h, m, 0, nil
}
