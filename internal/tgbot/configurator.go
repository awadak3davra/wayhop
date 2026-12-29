package tgbot

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Configurator is the part of the daemon that changes its configuration for a chat. Two rules hold
// for every method. Nothing secret comes back: names, states and addresses, never a key, a password, a
// subscription link or a token, so no view can leak one. And the daemon checks who asks (Actor) by
// itself, whatever the bot has already checked: a button is a convenience, not a permission.
//
// A change is saved the way the panel saves it, with the panel's own checks, and takes effect with the
// next Apply, which the bot offers as a test.
type Configurator interface {
	// Access is what the panel allows the chats to do.
	Access() Access
	// CheckPIN compares a typed PIN with the one set in the panel.
	CheckPIN(ctx context.Context, pin string) bool
	// Config is the saved configuration, as names and states.
	Config(ctx context.Context) ConfigView
	// Catalog is the panel's catalogue of ready-made lists.
	Catalog(ctx context.Context) []Preset
	// Change makes one saved change. ErrWeakens asks for Change.Strong: it takes protection away.
	Change(ctx context.Context, who Actor, c Change) (Changed, error)
	// PendingChanges is what is saved and not applied yet.
	PendingChanges(ctx context.Context) ([]PendingChange, error)

	// ReadImport reads a file, links or a subscription and keeps the connections in memory for
	// ImportTTL under the ticket in the preview. Nothing is saved.
	ReadImport(ctx context.Context, who Actor, src ImportSource) (ImportPreview, error)
	// SaveImport saves what a ticket holds; group, when not empty, also makes a group of it.
	SaveImport(ctx context.Context, who Actor, ticket, group string) (ImportResult, error)
	// PreviewReplace says what putting a ticket's one connection into conn would change.
	PreviewReplace(ctx context.Context, who Actor, ticket, conn string) (ReplacePreview, error)
	// SaveReplace does it, if conn is still what the preview read.
	SaveReplace(ctx context.Context, who Actor, ticket, conn, rev string) error
	// DropImport forgets a ticket.
	DropImport(ticket string)

	// Doctor finds out why a site does not open: where it goes, and whether it answers straight out
	// and through a tunnel.
	Doctor(ctx context.Context, site string) (SiteReport, error)
	// Components are the engines WayHop runs, with the updates known.
	Components(ctx context.Context) ([]Component, error)
	// InstallComponent updates one of them.
	InstallComponent(ctx context.Context, who Actor, id, version string) error
	// FoundTunnels are the router's own VPN connections WayHop does not use yet.
	FoundTunnels(ctx context.Context) []FoundTunnel

	// Record adds an entry to the journal of what the chats did, and Journal reads it, newest first.
	Record(e JournalEntry)
	Journal(limit int) []JournalEntry
}

// Actor is who asks for a change: the chat, the person in it, and their name for the journal.
type Actor struct {
	Chat, User int64
	Name       string
	Lang       string // the chat's language, for the name of something made for it
}

// Access is what the panel allows the chats to do.
type Access struct {
	// Basic: the panel left the chats with status and maintenance only.
	Basic bool
	// PIN: a PIN is set, and a change asks for it.
	PIN bool
	// Untrusted: the Bot API server is reached over plain HTTP outside the local network, so anybody on
	// the way can forge a button press. Nothing is changed from the chat then.
	Untrusted bool
}

// Refusals of a Configurator.
var (
	// ErrDenied: the daemon does not accept a change from this chat or person.
	ErrDenied = errors.New("this chat may not change the configuration")
	// ErrWeakens: the change would take protection away (a kill switch, a kill-switched list sent to the
	// provider). It is made only when asked again with Change.Strong.
	ErrWeakens = errors.New("this change takes protection away")
	// ErrStale: the thing changed since the button was drawn.
	ErrStale = errors.New("it changed since this was shown, so nothing was changed")
	// ErrGone: the thing no longer exists.
	ErrGone = errors.New("it is no longer there")
	// ErrTicket: the import the button belongs to is over.
	ErrTicket = errors.New("the file is no longer in memory: send it again")
)

// InUseError is the refusal to delete or switch off what something else goes through.
type InUseError struct {
	Name string
	By   []string // names of the groups and lists
	Rest bool     // everything no list names goes through it
	DNS  bool     // WayHop's DNS asks through it
}

func (e *InUseError) Error() string { return view{lang: Languages[0]}.inUse(e) }

func (v view) inUse(e *InUseError) string {
	var by []string
	for _, n := range e.By {
		by = append(by, "«"+n+"»")
	}
	if e.Rest {
		by = append(by, v.t("inuse.rest"))
	}
	if e.DNS {
		by = append(by, "DNS")
	}
	return v.t("inuse", e.Name, strings.Join(by, ", "))
}

// ImportTTL is how long a file waits in memory for its answer.
const ImportTTL = 10 * time.Minute

// Op is one kind of change.
type Op string

// The changes a chat can make. Everything else is refused by the daemon.
const (
	OpConnOn     Op = "conn.on"
	OpConnOff    Op = "conn.off"
	OpConnRename Op = "conn.rename"
	OpConnDelete Op = "conn.delete"
	OpListOn     Op = "list.on"
	OpListOff    Op = "list.off"
	OpListVia    Op = "list.via"    // Value: connection or group id, "direct", "block"
	OpListAdd    Op = "list.add"    // Values: sites and addresses
	OpListDrop   Op = "list.drop"   // Value: one of its own entries
	OpListNew    Op = "list.new"    // Value: outbound; Values: entries; Name
	OpListPreset Op = "list.preset" // ID: preset; Value: outbound
	OpListFetch  Op = "list.fetch"
	OpListDelete Op = "list.delete"
	OpGroupNew   Op = "group.new" // Value: mode; Values: members; Name
	OpGroupAdd   Op = "group.add" // Value: member
	OpGroupDrop  Op = "group.drop"
	OpGroupMode  Op = "group.mode" // Value: mode
	OpGroupKill  Op = "group.kill" // Value: "on" or "off"
	OpGroupDel   Op = "group.delete"
	OpDefault    Op = "default.via" // Value: outbound
	OpDNSUse     Op = "dns.use"     // Value: provider id
	OpDNSOff     Op = "dns.off"
	OpDNSLeak    Op = "dns.leak" // Value: "on" or "off"
	OpAdopt      Op = "conn.adopt"
	OpSite       Op = "address.via" // ID: a site; Value: outbound
	OpUndo       Op = "undo"        // ID, Kind: one pending change
	OpUndoAll    Op = "undo.all"    // every pending change
)

// Change is one change to make.
type Change struct {
	Op     Op
	ID     string
	Kind   string
	Value  string
	Values []string
	Name   string
	// Rev is what the button was drawn from: the change is refused when the object is another one by now.
	Rev string
	// Strong: the person was told that this takes protection away, and said yes.
	Strong bool
}

// Changed is what a change did.
type Changed struct {
	ID    string   // the object made or changed
	Name  string   // its name
	Notes []string // what the daemon wants said about it, in its own sentences
	Count int      // entries added, when that is what was asked
}

// PendingChange is one saved change that is not applied yet.
type PendingChange struct {
	ID, Kind string // what OpUndo names
	Name     string
	What     string // added | removed | changed
	Fields   []string
	// Before and After, for a change of one field that is not secret.
	Before, After string
	CanUndo       bool
	Rev           string // the applied configuration this was compared with
}

// ConfigView is the saved configuration without its secrets.
type ConfigView struct {
	Known   bool
	Conns   []ConnItem
	Groups  []GroupItem
	Lists   []ListItem
	Default RouteTo // where everything no list names goes
	DefRev  string
	DNS     DNSItem
	Core    bool // sing-box is installed, so lists of names can be carried by it
	Pending bool
	Applied bool // a configuration was applied and kept at least once
}

// RouteTo is a destination by id with its name.
type RouteTo struct {
	ID, Name string
	Kill     bool // a group with the kill switch on
}

// ConnItem is one connection.
type ConnItem struct {
	ID, Name, Kind string
	Server         string // host and port, as the exit's own card shows it
	Enabled        bool
	Problem        string // why it cannot be switched on, "" = nothing
	FromSub        bool
	NeedsCore      bool // it runs on sing-box
	UsedBy         []string
	Rev            string
}

// GroupItem is one group.
type GroupItem struct {
	ID, Name, Mode string // fastest | order | manual
	Members        []RouteTo
	Kill           bool
	UsedBy         []string
	Rev            string
}

// Group modes, as the panel names them.
const (
	ModeFastest = "fastest"
	ModeOrder   = "order"
	ModeManual  = "manual"
)

// ListItem is one routing list.
type ListItem struct {
	ID, Name string
	Enabled  bool
	Via      RouteTo
	Own      []string // its own entries
	OwnTotal int
	Feed     bool // it is also filled from a source
	Loaded   int  // entries the source gave
	Devices  bool // it is only for some devices
	Rev      string
}

// DNSItem is the name resolving set up in WayHop.
type DNSItem struct {
	On        bool
	Provider  string // the catalogue's name, or the server's address
	Via       string
	LeakProof bool
	Rev       string
	Offers    []DNSOffer
}

// DNSOffer is a DNS provider to choose from.
type DNSOffer struct{ ID, Name, Note string }

// Preset is a ready-made list.
type Preset struct {
	ID, Name, Category, Note string
	Suggest                  string // proxy | direct | block
	NeedsCore                bool
	Added                    bool
	Popular                  int // 1 is the most asked for, 0 = not ranked
}

// ImportSource is what to read. Exactly one of Data and URL is set.
type ImportSource struct {
	Name string // the file's name
	Data []byte
	URL  string // a subscription
}

// ImportPreview is what a file holds, without its keys.
type ImportPreview struct {
	Ticket   string
	Items    []ImportItem
	Total    int
	Skipped  []string // entries that could not be read, each with its reason
	Notes    []string
	Sub      string // the subscription's name
	Rev      string
	SameHost string // an existing connection to the same server, offered for a replacement
	SameName string
}

// ImportItem is one connection of a file.
type ImportItem struct {
	Name, Kind, Server string
	Have               string // the stored connection it already is
	Problem            string // it will be added switched off, because
	Warn               []string
}

// ImportResult is what was saved.
type ImportResult struct {
	Added, Updated, Same int
	IDs                  []string
	Names                []string
	Group                string
	GroupName            string
	Off                  []string // saved switched off, each with its reason
	Notes                []string
}

// ReplacePreview is what a replacement changes, never a key.
type ReplacePreview struct {
	Name, Was, Now string
	NewKeys        bool
	Changed        []string
	Kept           []string // what stays from the old server: importer.KeptPin and its like
	Unchanged      bool
	Problem        string
	Rev            string
}

// SiteReport is why a site opens or does not.
type SiteReport struct {
	Trace    Trace
	Direct   Reach // straight out through the provider
	Tunnel   Reach // through TunnelVia
	Via      RouteTo
	Now      RouteTo // where it goes by the rules; ID "" = by no rule, straight out
	List     string  // the list or rule that says so
	ListID   string
	ExitDown bool // where it goes is down
	NoTunnel bool // there is no tunnel to compare with
	Limited  string
}

// Reach is whether a site answered on one path.
type Reach string

// Answers of a path.
const (
	ReachUnknown Reach = ""
	ReachOK      Reach = "ok"
	ReachBlocked Reach = "blocked" // nothing came back, or the connection was cut
	ReachNoName  Reach = "no-name" // the name does not resolve
	ReachRefused Reach = "refused" // the site itself turned the request down
)

// Component is one engine.
type Component struct {
	ID, Name  string
	Installed string // version, "" = not installed
	Latest    string // a newer one to install, "" = none known
	Package   string // the package manager that owns it; then the bot does not touch it
	UsedBy    int
}

// FoundTunnel is a VPN connection of the router itself.
type FoundTunnel struct{ ID, Name, Kind string }

// JournalEntry is one thing a chat did.
type JournalEntry struct {
	At   time.Time `json:"at"`
	Chat int64     `json:"chat"`
	Who  string    `json:"who"`
	Op   string    `json:"op"`
	What string    `json:"what,omitempty"`
	Err  string    `json:"err,omitempty"`
}

// SiteListName is the name of the list the owner's own sites go into on their way to to.
func SiteListName(lang string, to RouteTo) string {
	v := view{lang: lang}
	return v.t("ls.mine") + ": " + v.destPlain(RouteTo{ID: to.ID, Name: to.Name})
}

// connByID, groupByID and listByID find an object of the view.
func (c ConfigView) connByID(id string) (ConnItem, bool) {
	for _, x := range c.Conns {
		if x.ID == id {
			return x, true
		}
	}
	return ConnItem{}, false
}

func (c ConfigView) groupByID(id string) (GroupItem, bool) {
	for _, x := range c.Groups {
		if x.ID == id {
			return x, true
		}
	}
	return GroupItem{}, false
}

func (c ConfigView) listByID(id string) (ListItem, bool) {
	for _, x := range c.Lists {
		if x.ID == id {
			return x, true
		}
	}
	return ListItem{}, false
}

// tunnels are the places traffic can be sent through: groups first, then the connections that are on.
func (c ConfigView) tunnels() []RouteTo {
	var out []RouteTo
	for _, g := range c.Groups {
		out = append(out, RouteTo{ID: g.ID, Name: g.Name, Kill: g.Kill})
	}
	for _, x := range c.Conns {
		if x.Enabled {
			out = append(out, RouteTo{ID: x.ID, Name: x.Name})
		}
	}
	return out
}

// throughTunnel says whether a destination is a connection or a group.
func throughTunnel(id string) bool { return id != "" && id != "direct" && id != "block" }

// connectionKind is a protocol as people write it.
func connectionKind(kind string) string {
	switch strings.ToLower(kind) {
	case "wireguard":
		return "WireGuard"
	case "amneziawg":
		return "AmneziaWG"
	case "vless", "vmess":
		return strings.ToUpper(kind)
	case "shadowsocks":
		return "Shadowsocks"
	case "trojan":
		return "Trojan"
	case "hysteria2":
		return "Hysteria2"
	case "openvpn":
		return "OpenVPN"
	}
	return kind
}
