package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/model"
	"wayhop/internal/netdiag"
	"wayhop/internal/tgbot"
	"wayhop/internal/updater"
)

// tgdoctor.go answers the chat's questions that need more than the saved configuration: why a site does
// not open, which engines there are, and what the chats changed.

// chatLooksPerHour bounds the site checks: each opens the site twice from the router.
const chatLooksPerHour = 30

func (s *Server) takeChatLook(now time.Time) bool {
	s.tgConf.mu.Lock()
	defer s.tgConf.mu.Unlock()
	s.tgConf.looks = slices.DeleteFunc(s.tgConf.looks, func(t time.Time) bool { return now.Sub(t) > time.Hour })
	if len(s.tgConf.looks) >= chatLooksPerHour {
		return false
	}
	s.tgConf.looks = append(s.tgConf.looks, now)
	return true
}

// Doctor implements tgbot.Configurator.
func (b tgBackend) Doctor(ctx context.Context, site string) (tgbot.SiteReport, error) {
	s := b.s
	site = strings.ToLower(strings.TrimSpace(site))
	if !validRouteHintKey(site) || s.store == nil {
		return tgbot.SiteReport{}, tgbot.ErrBadTarget
	}
	if ip, err := netip.ParseAddr(site); err == nil && !routeHintPublic(ip) {
		return tgbot.SiteReport{}, tgbot.ErrBadTarget // the devices at home are not sites, and the chat does not feel for them
	}
	p := s.store.Profile()
	r := tgbot.SiteReport{Now: routeTo(&p, defaultOutbound(&p))}
	via := defaultOutbound(&p)
	if !throughExit(via) {
		via, _ = routeHintExit(&p)
	}
	if !s.takeChatLook(time.Now()) {
		r.Limited = errRouteHintBudget.Error()
	}
	var wg sync.WaitGroup
	trace, err := b.Trace(ctx, site)
	if err != nil {
		return tgbot.SiteReport{}, err
	}
	r.Trace = trace
	for _, m := range trace.Configured {
		if m.Kind != "rule" && m.Kind != "list" {
			continue
		}
		r.Now, r.List, r.ListID = routeTo(&p, m.Via), m.Name, m.ID
		if m.Kind == "rule" || r.List == "" {
			r.List = m.ID
		}
		if throughExit(m.Via) {
			via = m.Via
		}
		break
	}
	r.NoTunnel, r.Via = via == "", routeTo(&p, via)
	r.ExitDown = throughExit(r.Now.ID) && b.exitDown(r.Now.ID)
	if r.Limited != "" {
		return r, nil
	}
	if s.config().Demo { // the demo opens nothing; it shows the case the button is for
		r.Direct, r.Tunnel = tgbot.ReachBlocked, tgbot.ReachOK
		return r, nil
	}
	target := "https://" + site + "/"
	probe := func(tag string, to *tgbot.Reach) {
		defer wg.Done()
		*to = reachOf(s.siteProbe(ctx, target, tag))
	}
	wg.Add(1)
	go probe(model.OutboundDirect, &r.Direct)
	if !r.NoTunnel {
		wg.Add(1)
		go probe(via, &r.Tunnel)
	}
	wg.Wait()
	return r, nil
}

// siteProbe opens target through one way out; the route hints' own probe, so that a test replaces one.
func (s *Server) siteProbe(ctx context.Context, target, tag string) netdiag.Reach {
	if h := s.hints(); h.probe != nil {
		return h.probe(ctx, target, tag)
	}
	return s.probeExit(ctx, target, tag)
}

// throughExit says whether an outbound is a connection or a group.
func throughExit(id string) bool {
	return id != "" && id != model.OutboundDirect && id != model.OutboundBlock
}

func (b tgBackend) exitDown(id string) bool {
	if b.s.monitor == nil {
		return false
	}
	for _, v := range b.s.monitor.Snapshot() {
		if v.ID == id {
			return v.State == "down"
		}
	}
	return false
}

// reachOf is a probe's answer in the chat's terms. A probe that could not run says nothing about the site.
func reachOf(r netdiag.Reach) tgbot.Reach {
	switch {
	case r.Reachable && (r.Status == http.StatusForbidden || r.Status == http.StatusUnavailableForLegalReasons):
		return tgbot.ReachRefused
	case r.Reachable:
		return tgbot.ReachOK
	case strings.HasPrefix(r.Err, "cannot resolve"):
		return tgbot.ReachNoName
	case strings.HasPrefix(r.Err, "refusing"), strings.HasPrefix(r.Err, "interface "), strings.HasPrefix(r.Err, "invalid"), strings.HasPrefix(r.Err, "no interface"):
		return tgbot.ReachUnknown
	}
	return tgbot.ReachBlocked
}

// latestSeen is the newest release of an engine that is not installed, as read at a time.
type latestSeen struct {
	version string
	at      time.Time
}

// Components implements tgbot.Configurator: the engines that are installed, and the ones the saved
// configuration needs and does not have.
func (b tgBackend) Components(ctx context.Context) ([]tgbot.Component, error) {
	s := b.s
	if s.updater == nil || s.store == nil {
		return nil, tgbot.ErrUnavailable
	}
	p := s.store.Profile()
	var out []tgbot.Component
	for _, e := range updater.Engines {
		if !e.RouterUsed() {
			continue
		}
		pkg := s.updater.EnginePackageStatus(ctx, e)
		inst := s.updater.InstalledFor(e, pkg)
		used, needed := b.engineUse(ctx, &p, e)
		if !inst.Present && !needed && e.Role != "core" {
			continue
		}
		c := tgbot.Component{ID: e.ID, Name: e.Name, UsedBy: used}
		if inst.Present {
			c.Installed = inst.Version
			if inst.Variant != "" && inst.Label != "" {
				c.Installed = inst.Label
			}
			st, err := s.compCheck(ctx, e.ID)
			if err == nil && st.Available {
				c.Latest = st.Latest
			}
		} else {
			c.Latest = s.latestRelease(ctx, e)
		}
		if pkg.Managed {
			c.Package = pkg.Package
		} else if !pkg.OwnershipKnown {
			c.Latest = "" // the install would be refused
		}
		out = append(out, c)
	}
	return out, nil
}

// engineUse is how many connections or features use e, and whether one of them cannot run without it.
func (b tgBackend) engineUse(ctx context.Context, p *model.Profile, e updater.Engine) (used int, needed bool) {
	switch {
	case e.Role == "core":
		for i := range p.Endpoints {
			if p.Endpoints[i].Enabled && p.Endpoints[i].Engine == model.EngineSingBox {
				used++
			}
		}
	case e.Role == "socks-plugin":
		used = len(engineUsers(*p, model.Engine(e.ID)))
	case e.ID == tgBridgeEngineID && b.s.config().TelegramBridge.Enabled:
		used = 1
	case e.ID == awgGoEngine:
		st := b.s.awgComponent(ctx, *p)
		// A KeeneticOS that would run these connections itself comes before the plugin.
		return len(st.Connections), st.Needed && st.Release == ""
	}
	return used, used > 0
}

// latestRelease is the newest release of an engine that is not here, asked for at most once an hour.
func (s *Server) latestRelease(ctx context.Context, e updater.Engine) string {
	s.tgConf.mu.Lock()
	seen, ok := s.tgConf.latest[e.ID]
	s.tgConf.mu.Unlock()
	if ok && time.Since(seen.at) < time.Hour {
		return seen.version
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	rels, err := s.updater.List(ctx, e, 15)
	if err != nil {
		return ""
	}
	seen = latestSeen{version: updater.LatestStable(rels), at: time.Now()}
	s.tgConf.mu.Lock()
	defer s.tgConf.mu.Unlock()
	if s.tgConf.latest == nil {
		s.tgConf.latest = map[string]latestSeen{}
	}
	s.tgConf.latest[e.ID] = seen
	return seen.version
}

// InstallComponent implements tgbot.Configurator. Only the version the list offers is installed: an
// older one, with a known hole in it, is not to be had from a chat.
func (b tgBackend) InstallComponent(ctx context.Context, who tgbot.Actor, id, version string) error {
	if err := b.mayChange(who); err != nil {
		return err
	}
	all, err := b.Components(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(c tgbot.Component) bool { return c.ID == id })
	switch {
	case i < 0:
		return tgbot.ErrGone
	case all[i].Package != "":
		return &tgbot.DaemonError{Message: "the router's package manager installed this: update it there"}
	case version == "" || all[i].Latest != version:
		return tgbot.ErrStale
	}
	return b.panel(ctx, b.s.handleUpdaterInstall, panelCall{id: id, body: map[string]string{"version": version}}, nil)
}

// FoundTunnels implements tgbot.Configurator.
func (b tgBackend) FoundTunnels(ctx context.Context) []tgbot.FoundTunnel {
	if b.s.store == nil {
		return nil
	}
	disc := b.s.discoverNative(ctx)
	p := b.s.store.Profile()
	var out []tgbot.FoundTunnel
	for _, v := range withoutWayHopNDM(disc.VPNs, b.s.wayhopNDMInterfaces()) {
		if id, _ := nativeAdoptionAmong(p.Endpoints, v, disc.VPNs); id == "" {
			out = append(out, tgbot.FoundTunnel{ID: v.Iface, Name: nameOrID(strings.TrimSpace(v.Name), v.Iface), Kind: v.Type})
		}
	}
	return out
}

// The journal of what the chats did lives in one file beside the daemon's other data. A line is some 200
// bytes and a change made by hand, so appending one costs the flash next to nothing; at the bound the
// older half goes.
const (
	chatJournalName = "telegram-actions.jsonl"
	chatJournalMax  = 32 << 10
	chatJournalKeep = 100
)

func (s *Server) chatJournalPath() string {
	if d := s.config().DataDir; d != "" {
		return filepath.Join(d, chatJournalName)
	}
	return ""
}

// readChatJournalLocked reads the file once. Caller holds tgConf.mu.
func (s *Server) readChatJournalLocked(path string) {
	if s.tgConf.read || path == "" {
		return
	}
	s.tgConf.read = true
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	s.tgConf.torn = len(raw) > 0 && raw[len(raw)-1] != '\n'
	for _, line := range bytes.Split(raw, []byte("\n")) {
		var e tgbot.JournalEntry
		if json.Unmarshal(line, &e) == nil && !e.At.IsZero() { // a line a power cut broke is left out
			s.tgConf.journal = append(s.tgConf.journal, e)
		}
	}
	s.trimChatJournalLocked()
}

func (s *Server) trimChatJournalLocked() {
	if n := len(s.tgConf.journal); n > chatJournalKeep {
		s.tgConf.journal = slices.Clone(s.tgConf.journal[n-chatJournalKeep:])
	}
}

// Record implements tgbot.Configurator.
func (b tgBackend) Record(e tgbot.JournalEntry) {
	if e.At.IsZero() {
		e.At = time.Now()
	}
	e.At = e.At.UTC().Truncate(time.Second)
	e.Who, e.What, e.Err = clip(chatWords(e.Who), 64), clip(chatWords(e.What), 120), clip(chatWords(e.Err), 200)
	s := b.s
	path := s.chatJournalPath()
	s.tgConf.mu.Lock()
	defer s.tgConf.mu.Unlock()
	s.readChatJournalLocked(path)
	s.tgConf.journal = append(s.tgConf.journal, e)
	s.trimChatJournalLocked()
	if path == "" {
		return
	}
	if err := s.writeChatJournalLocked(path, e); err != nil {
		log.Printf("wayhop: the Telegram bot's journal could not be written: %v", err)
	}
}

func (s *Server) writeChatJournalLocked(path string, e tgbot.JournalEntry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if line = append(line, '\n'); s.tgConf.torn {
		line = append([]byte{'\n'}, line...)
	}
	s.tgConf.torn = false
	if fi, err := os.Stat(path); err == nil && fi.Size()+int64(len(line)) > chatJournalMax {
		var all bytes.Buffer
		keep := s.tgConf.journal
		for _, x := range keep[len(keep)/2:] {
			raw, _ := json.Marshal(x)
			all.Write(append(raw, '\n'))
		}
		return atomicfile.Write(path, all.Bytes(), 0o600)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(line)
	return errors.Join(err, f.Close())
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// Journal implements tgbot.Configurator.
func (b tgBackend) Journal(limit int) []tgbot.JournalEntry {
	path := b.s.chatJournalPath()
	b.s.tgConf.mu.Lock()
	defer b.s.tgConf.mu.Unlock()
	b.s.readChatJournalLocked(path)
	all := b.s.tgConf.journal
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	out := slices.Clone(all)
	slices.Reverse(out)
	return out
}

// handleTelegramActions (GET /api/telegram/actions) is what the chats changed, newest first.
func (s *Server) handleTelegramActions(w http.ResponseWriter, r *http.Request) {
	writeJSONNoStore(w, http.StatusOK, map[string]any{"actions": append([]tgbot.JournalEntry{}, tgBackend{s}.Journal(chatJournalKeep)...)})
}
