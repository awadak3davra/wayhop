package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/netdiag"
	"wayhop/internal/tgbot"
)

// The daemon's half of the threat table in docs/TELEGRAM_BOT.md (development repository). The bot's own checks are in
// internal/tgbot; here every method is called as if they had all been got past.

const chatOwner = 7001

var ownerActor = tgbot.Actor{Chat: chatOwner, User: chatOwner, Name: "Sam", Lang: "en"}

// asOwner pairs the owner's chat with a server that has none, for the tests of what an owner asks for.
func asOwner(s *Server) tgbot.Actor {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	s.cfg.Telegram.Chats = []config.TelegramChat{{ID: chatOwner, Name: "Sam", Role: config.TelegramOwner}}
	return ownerActor
}

// chatServer is a saved configuration the owner's chat may change: two connections, a group with a kill
// switch and one without, and a list through each.
func chatServer(t *testing.T) (*Server, tgBackend) {
	t.Helper()
	s := tgServer(t)
	s.allowInternalFetch = true
	if err := s.UpdateTelegram(func(tg *config.Telegram) error {
		tg.Token = tgTestToken
		tg.Chats = []config.TelegramChat{{ID: chatOwner, Name: "Sam", Role: config.TelegramOwner},
			{ID: 7002, Name: "Pat", Role: config.TelegramViewer}, {ID: 7003, Name: "Log", Role: config.TelegramAlerts}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	conn := func(id, host string) model.Endpoint {
		e := opshandlers_awgEndpoint(id)
		e.Name, e.Server = strings.ToUpper(id), host
		return e
	}
	put := func(p *model.Profile) bool {
		p.Endpoints = []model.Endpoint{conn("one", "198.51.100.10"), conn("two", "198.51.100.20"), conn("spare", "198.51.100.25")}
		p.Groups = []model.Group{{ID: "held", Name: "Held", Type: model.GroupFallback, Members: []string{"one"}, KillSwitch: true, Test: newGroupTest()},
			{ID: "open", Name: "Open", Type: model.GroupURLTest, Members: []string{"one", "two"}, Test: newGroupTest()}}
		p.RoutingLists = []model.RoutingList{{ID: "safe", Name: "Safe", Enabled: true, Outbound: "held", Manual: []string{"bank.example"}},
			{ID: "free", Name: "Free", Enabled: true, Outbound: "open", Manual: []string{"video.example"}}}
		return true
	}
	if err := s.store.Reconcile(put); err != nil {
		t.Fatal(err)
	}
	return s, tgBackend{s}
}

func change(t *testing.T, b tgBackend, c tgbot.Change) tgbot.Changed {
	t.Helper()
	done, err := b.Change(context.Background(), ownerActor, c)
	if err != nil {
		t.Fatalf("%s %s: %v", c.Op, c.ID, err)
	}
	return done
}

// Only the owner of the router, in the private chat the panel paired, changes anything: not a viewer, not
// somebody who presses in the owner's chat, not a group, not a chat that was let go, and nobody at all
// when the panel leaves the chats with "basic" or the Bot API is reached in the clear.
func TestChatChangesComeFromTheOwnerAlone(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	tries := map[string]func(tgbot.Actor) error{
		"change": func(a tgbot.Actor) error {
			_, err := b.Change(ctx, a, tgbot.Change{Op: tgbot.OpConnOff, ID: "spare", Strong: true})
			return err
		},
		"read": func(a tgbot.Actor) error {
			_, err := b.ReadImport(ctx, a, tgbot.ImportSource{Data: []byte("x")})
			return err
		},
		"save":    func(a tgbot.Actor) error { _, err := b.SaveImport(ctx, a, "x", ""); return err },
		"compare": func(a tgbot.Actor) error { _, err := b.PreviewReplace(ctx, a, "x", "one"); return err },
		"replace": func(a tgbot.Actor) error { return b.SaveReplace(ctx, a, "x", "one", "r") },
		"install": func(a tgbot.Actor) error { return b.InstallComponent(ctx, a, "sing-box", "1.0.0") },
	}
	upkeep := map[string]func(tgbot.Actor) error{
		"restart": func(a tgbot.Actor) error { return b.RestartDaemon(ctx, a) },
		"lists":   func(a tgbot.Actor) error { _, err := b.RefreshLists(ctx, a); return err },
		"sub":     func(a tgbot.Actor) error { _, err := b.RefreshSubscription(ctx, a); return err },
		"apply":   func(a tgbot.Actor) error { return b.ApplyTest(ctx, a, "r", nil) },
		"routing": func(a tgbot.Actor) error { return b.SetRouting(ctx, a, false) },
		"backup":  func(a tgbot.Actor) error { _, _, err := b.Backup(ctx, a); return err },
		"update":  func(a tgbot.Actor) error { _, err := b.UpdateInstall(ctx, a, "9.9.9"); return err },
	}
	for name, try := range upkeep {
		tries[name] = try
	}
	refused := func(why string, a tgbot.Actor) {
		t.Helper()
		before := s.store.Gen()
		for name, try := range tries {
			if err := try(a); !errors.Is(err, tgbot.ErrDenied) {
				t.Errorf("%s: %s = %v, want a refusal", why, name, err)
			}
		}
		if s.store.Gen() != before {
			t.Errorf("%s: the configuration was changed", why)
		}
	}
	refused("a viewer", tgbot.Actor{Chat: 7002, User: 7002})
	refused("an alerts chat", tgbot.Actor{Chat: 7003, User: 7003})
	refused("somebody else in the owner's chat", tgbot.Actor{Chat: chatOwner, User: 7009})
	refused("a group", tgbot.Actor{Chat: -100, User: chatOwner})
	refused("nobody", tgbot.Actor{})
	refused("a chat that is not paired", tgbot.Actor{Chat: 7010, User: 7010})

	set := func(f func(*config.Telegram)) {
		t.Helper()
		if err := s.UpdateTelegram(func(tg *config.Telegram) error { f(tg); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	set(func(tg *config.Telegram) { tg.Control = config.TelegramBasic })
	for name := range upkeep { // "basic" leaves the upkeep to the owners, as before the settings came
		delete(tries, name)
	}
	refused("basic control", ownerActor)
	if err := b.mayMaintain(ownerActor); err != nil {
		t.Errorf("basic control took the upkeep too: %v", err)
	}
	for name, try := range upkeep {
		tries[name] = try
	}
	set(func(tg *config.Telegram) { tg.Control = ""; tg.APIBase = "http://relay.example:8081" })
	refused("a Bot API server in the clear", ownerActor)
	set(func(tg *config.Telegram) { tg.APIBase = "" })
	change(t, b, tgbot.Change{Op: tgbot.OpConnOff, ID: "spare"})
	set(func(tg *config.Telegram) { tg.Chats = tg.Chats[1:] })
	refused("an owner that was unpaired", ownerActor)
}

func TestTrustedBotAPIServer(t *testing.T) {
	for base, want := range map[string]bool{"": true, "https://relay.example": true, "http://192.168.1.5:8081": true, "http://localhost:8081": true,
		"http://[fd00::5]:8081": true, "http://relay.example": false, "http://198.51.100.9:8081": false, "ftp://relay.example": false} {
		if trustedAPIBase(base) != want {
			t.Errorf("trusted(%q) = %v", base, !want)
		}
	}
}

// What takes protection away is not saved until the owner was told so and said yes to that.
func TestChatChangeThatWeakensAsksFirst(t *testing.T) {
	setup := func(t *testing.T, to string) (*Server, tgBackend) {
		s, b := chatServer(t)
		if to != "" {
			change(t, b, tgbot.Change{Op: tgbot.OpDefault, Value: to})
		}
		return s, b
	}
	for _, tc := range []struct {
		why     string
		rest    string // where everything else goes
		c       tgbot.Change
		weakens bool
	}{
		{"kill switch off", "", tgbot.Change{Op: tgbot.OpGroupKill, ID: "held", Value: "off"}, true},
		{"kill switch on", "", tgbot.Change{Op: tgbot.OpGroupKill, ID: "open", Value: "on"}, false},
		{"held list to the provider", "", tgbot.Change{Op: tgbot.OpListVia, ID: "safe", Value: "direct"}, true},
		{"held list to an open group", "", tgbot.Change{Op: tgbot.OpListVia, ID: "safe", Value: "open"}, true},
		{"held list blocked", "", tgbot.Change{Op: tgbot.OpListVia, ID: "safe", Value: "block"}, false},
		{"open list to the held group", "", tgbot.Change{Op: tgbot.OpListVia, ID: "free", Value: "held"}, false},
		{"held list off", "", tgbot.Change{Op: tgbot.OpListOff, ID: "safe"}, true},
		{"held list off, the rest held too", "held", tgbot.Change{Op: tgbot.OpListOff, ID: "safe"}, false},
		{"held list deleted", "", tgbot.Change{Op: tgbot.OpListDelete, ID: "safe"}, true},
		{"a site off a held list", "", tgbot.Change{Op: tgbot.OpListDrop, ID: "safe", Value: "bank.example"}, true},
		{"the rest from held to straight out", "held", tgbot.Change{Op: tgbot.OpDefault, Value: "direct"}, true},
		{"the rest from straight out to held", "", tgbot.Change{Op: tgbot.OpDefault, Value: "held"}, false},
		{"a held site straight out", "", tgbot.Change{Op: tgbot.OpSite, ID: "bank.example", Value: "direct"}, true},
		{"a site to an open group, the rest held", "held", tgbot.Change{Op: tgbot.OpSite, ID: "news.example", Value: "open"}, true},
		{"sites on an open list, the rest held", "held", tgbot.Change{Op: tgbot.OpListAdd, ID: "free", Values: []string{"a.example"}}, true},
		{"a new list past the held rest", "held", tgbot.Change{Op: tgbot.OpListNew, Name: "New", Value: "direct", Values: []string{"a.example"}}, true},
		{"a new list", "", tgbot.Change{Op: tgbot.OpListNew, Name: "New", Value: "open", Values: []string{"a.example"}}, false},
	} {
		t.Run(tc.why, func(t *testing.T) {
			s, b := setup(t, tc.rest)
			before := s.store.Gen()
			_, err := b.Change(context.Background(), ownerActor, tc.c)
			if !tc.weakens {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if !errors.Is(err, tgbot.ErrWeakens) || s.store.Gen() != before {
				t.Fatalf("err %v, saved %v", err, s.store.Gen() != before)
			}
			tc.c.Strong = true
			change(t, b, tc.c)
			if s.store.Gen() == before {
				t.Fatal("the yes saved nothing")
			}
		})
	}
}

// A button drawn from an older configuration changes nothing.
func TestChatChangeFromAnOldButton(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	v := b.Config(ctx)
	old := map[string]tgbot.Change{
		"connection": {Op: tgbot.OpConnDelete, ID: "two", Rev: v.Conns[1].Rev},
		"list":       {Op: tgbot.OpListOff, ID: "free", Rev: v.Lists[1].Rev},
		"group":      {Op: tgbot.OpGroupMode, ID: "open", Value: tgbot.ModeOrder, Rev: v.Groups[1].Rev},
		"default":    {Op: tgbot.OpDefault, Value: "open", Rev: v.DefRev},
		"dns":        {Op: tgbot.OpDNSUse, Value: v.DNS.Offers[0].ID, Rev: v.DNS.Rev},
	}
	change(t, b, tgbot.Change{Op: tgbot.OpConnRename, ID: "two", Value: "Second"})
	change(t, b, tgbot.Change{Op: tgbot.OpListAdd, ID: "free", Values: []string{"more.example"}})
	change(t, b, tgbot.Change{Op: tgbot.OpGroupMode, ID: "open", Value: tgbot.ModeManual})
	change(t, b, tgbot.Change{Op: tgbot.OpDefault, Value: "two"})
	change(t, b, tgbot.Change{Op: tgbot.OpDNSUse, Value: v.DNS.Offers[1].ID})
	before := s.store.Gen()
	for what, c := range old {
		if _, err := b.Change(ctx, ownerActor, c); !errors.Is(err, tgbot.ErrStale) {
			t.Errorf("%s: %v, want stale", what, err)
		}
	}
	for what, c := range map[string]tgbot.Change{"connection": {Op: tgbot.OpConnOn, ID: "gone"}, "list": {Op: tgbot.OpListOn, ID: "gone"},
		"group": {Op: tgbot.OpGroupMode, ID: "gone"}, "destination": {Op: tgbot.OpDefault, Value: "gone"}, "undo": {Op: tgbot.OpUndo, ID: "gone"}} {
		if _, err := b.Change(ctx, ownerActor, c); !errors.Is(err, tgbot.ErrGone) {
			t.Errorf("%s that is gone: %v", what, err)
		}
	}
	if _, err := b.Change(ctx, ownerActor, tgbot.Change{Op: "panel.password", Value: "x", Strong: true}); !errors.Is(err, tgbot.ErrDenied) {
		t.Errorf("an operation there is none of: %v", err)
	}
	if s.store.Gen() != before {
		t.Error("a refused button changed the configuration")
	}
}

func TestChatEditsConnectionsAndGroups(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	change(t, b, tgbot.Change{Op: tgbot.OpConnRename, ID: "spare", Value: "  Second home "})
	change(t, b, tgbot.Change{Op: tgbot.OpConnOff, ID: "spare"})
	p := s.store.Profile()
	if e := p.EndpointByID("spare"); e.Name != "Second home" || e.Enabled {
		t.Fatalf("%+v", e)
	}
	if _, err := b.Change(ctx, ownerActor, tgbot.Change{Op: tgbot.OpConnRename, ID: "two", Value: "a\nb"}); err == nil {
		t.Error("a name of two lines was taken")
	}
	var de *tgbot.DaemonError
	var used *tgbot.InUseError
	if _, err := b.Change(ctx, ownerActor, tgbot.Change{Op: tgbot.OpDefault, Value: "spare"}); !errors.As(err, &de) || !strings.Contains(de.Message, "switched off") {
		t.Errorf("everything sent into a connection that is off: %v", err)
	}
	if _, err := b.Change(ctx, ownerActor, tgbot.Change{Op: tgbot.OpConnDelete, ID: "one"}); !errors.As(err, &used) || !slices.Contains(used.By, "Held") {
		t.Errorf("a connection in use was deleted: %v", err)
	}
	if _, err := b.Change(ctx, ownerActor, tgbot.Change{Op: tgbot.OpConnOff, ID: "two"}); !errors.As(err, &used) || used.Error() != "«TWO» is still used by: «Open». Change that first" {
		t.Errorf("a group's member was switched off: %v", err)
	}
	change(t, b, tgbot.Change{Op: tgbot.OpConnOn, ID: "spare"})

	done := change(t, b, tgbot.Change{Op: tgbot.OpGroupNew, Name: "Open", Value: tgbot.ModeFastest, Values: []string{"one", "two"}})
	p = s.store.Profile()
	g := p.GroupByID(done.ID)
	if g == nil || g.Name != "Open 2" || g.Type != model.GroupURLTest || g.KillSwitch || !g.InterruptOnSwitch || g.Test == nil {
		t.Fatalf("new group %+v (%+v)", g, done)
	}
	if _, err := b.Change(ctx, ownerActor, tgbot.Change{Op: tgbot.OpGroupAdd, ID: "held", Value: "direct"}); !errors.Is(err, tgbot.ErrGone) {
		t.Errorf("the provider was put into a kill-switched group: %v", err)
	}
	change(t, b, tgbot.Change{Op: tgbot.OpGroupAdd, ID: "held", Value: "two"})
	change(t, b, tgbot.Change{Op: tgbot.OpGroupDrop, ID: "held", Value: "one"})
	if _, err := b.Change(ctx, ownerActor, tgbot.Change{Op: tgbot.OpGroupDrop, ID: "held", Value: "two"}); !errors.As(err, &de) {
		t.Errorf("the last member left a group: %v", err)
	}
	p = s.store.Profile()
	if g := p.GroupByID("held"); !slices.Equal(g.Members, []string{"two"}) || !g.KillSwitch {
		t.Fatalf("%+v", g)
	}
	change(t, b, tgbot.Change{Op: tgbot.OpGroupDel, ID: done.ID})
	if _, err := b.Change(ctx, ownerActor, tgbot.Change{Op: tgbot.OpGroupDel, ID: "open"}); !errors.As(err, &used) || !slices.Equal(used.By, []string{"Free"}) {
		t.Errorf("a group in use was deleted: %v", err)
	}
}

func TestChatEditsLists(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	list := func(id string) model.RoutingList {
		t.Helper()
		p := s.store.Profile()
		l := p.RoutingListByID(id)
		if l == nil {
			t.Fatalf("no list %s", id)
		}
		return *l
	}
	if done := change(t, b, tgbot.Change{Op: tgbot.OpListAdd, ID: "free", Values: []string{"video.example", "tv.example", " tv.example "}}); done.Count != 1 {
		t.Errorf("added %d", done.Count)
	}
	change(t, b, tgbot.Change{Op: tgbot.OpListDrop, ID: "free", Value: "video.example"})
	change(t, b, tgbot.Change{Op: tgbot.OpListVia, ID: "free", Value: "two"})
	if l := list("free"); !slices.Equal(l.Manual, []string{"tv.example"}) || l.Outbound != "two" || !l.Enabled {
		t.Errorf("%+v", l)
	}
	change(t, b, tgbot.Change{Op: tgbot.OpListOff, ID: "free"})
	if list("free").Enabled {
		t.Error("still on")
	}
	done := change(t, b, tgbot.Change{Op: tgbot.OpListNew, Name: "Free", Value: "open", Values: []string{"a.example", "203.0.113.0/24"}})
	if l := list(done.ID); l.Name != "Free 2" || len(l.Manual) != 2 || done.Count != 2 || !l.Enabled {
		t.Errorf("%+v %+v", l, done)
	}
	if _, err := b.Change(ctx, ownerActor, tgbot.Change{Op: tgbot.OpListAdd, ID: "free", Values: []string{"not a site"}}); err == nil {
		t.Error("the panel's own check of an entry was passed by")
	}
	change(t, b, tgbot.Change{Op: tgbot.OpListDelete, ID: done.ID})
	p := s.store.Profile()
	if p.RoutingListByID(done.ID) != nil {
		t.Error("the list is still there")
	}
}

// A ready-made list is added as the panel's catalogue adds it, once.
func TestChatAddsAReadyMadeList(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	var pick tgbot.Preset
	for _, x := range b.Catalog(ctx) {
		if x.Popular > 0 && !x.NeedsCore && (pick.ID == "" || x.Popular < pick.Popular) {
			pick = x
		}
	}
	if pick.ID == "" || pick.Added {
		t.Fatalf("nothing popular in the catalogue: %+v", pick)
	}
	done := change(t, b, tgbot.Change{Op: tgbot.OpListPreset, ID: pick.ID, Value: "open", Name: "My list"})
	p := s.store.Profile()
	if l := p.RoutingListByID(done.ID); l == nil || l.Outbound != "open" || l.Name != "My list" || l.Source+l.CIDRSource+l.DomainSource == "" {
		t.Fatalf("%+v", l)
	}
	for _, x := range b.Catalog(ctx) {
		if x.ID == pick.ID && !x.Added {
			t.Error("the catalogue still offers it")
		}
	}
	var de *tgbot.DaemonError
	if _, err := b.Change(ctx, ownerActor, tgbot.Change{Op: tgbot.OpListPreset, ID: pick.ID, Value: "open"}); !errors.As(err, &de) {
		t.Errorf("added twice: %v", err)
	}
}

// siteOutbound is where the saved configuration sends site, by its rules and lists in their order.
func siteOutbound(p *model.Profile, site string) string {
	if cands, _ := traceCandidates(siteKey(site), nil, p, nil); len(cands) > 0 {
		return cands[0].Outbound
	}
	return defaultOutbound(p)
}

// One site sent another way lands in the owner's own list for that way, leaves the hand-made list it was
// on, and stands before a list that would take it first.
func TestChatSendsOneSiteAnotherWay(t *testing.T) {
	s, b := chatServer(t)
	where := func(site string) string {
		p := s.store.Profile()
		return siteOutbound(&p, site)
	}
	change(t, b, tgbot.Change{Op: tgbot.OpSite, ID: "WWW.Video.example", Value: "two"})
	if got := where("video.example"); got != "two" {
		t.Fatalf("goes to %q", got)
	}
	p := s.store.Profile()
	if l := p.RoutingListByID("free"); len(l.Manual) != 0 {
		t.Errorf("still on the list it left: %v", l.Manual)
	}
	n := len(p.RoutingLists)
	done := change(t, b, tgbot.Change{Op: tgbot.OpSite, ID: "news.example", Value: "two"})
	p = s.store.Profile()
	if l := p.RoutingListByID(done.ID); len(p.RoutingLists) != n || !slices.Contains(l.Manual, "news.example") {
		t.Errorf("a second list was made: %+v", p.RoutingLists)
	}
	// A list filled from a source may hold any site, so the owner's own goes before it.
	if err := s.store.Reconcile(func(p *model.Profile) bool {
		p.RoutingLists = append([]model.RoutingList{{ID: "feed", Name: "Feed", Enabled: true, Outbound: "open", DomainSource: "https://lists.example/a",
			DomainCache: []string{"shop.example"}}}, p.RoutingLists...)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if where("shop.example") != "open" {
		t.Fatal("the fixture's feed does not name the site")
	}
	change(t, b, tgbot.Change{Op: tgbot.OpSite, ID: "shop.example", Value: "two"})
	if got := where("shop.example"); got != "two" {
		t.Errorf("the feed still takes it: %q", got)
	}
	if err := s.store.Reconcile(func(p *model.Profile) bool {
		p.Rules = append(p.Rules, model.Rule{ID: "r1", Domain: []string{"ruled.example"}, Outbound: "open"})
		return true
	}); err != nil {
		t.Fatal(err)
	}
	var de *tgbot.DaemonError
	if _, err := b.Change(context.Background(), ownerActor, tgbot.Change{Op: tgbot.OpSite, ID: "ruled.example", Value: "two"}); !errors.As(err, &de) {
		t.Errorf("a list cannot beat a rule, and nothing said so: %v", err)
	}
	for _, bad := range []string{"", "a b", "http://x/", "x", "../etc"} {
		if _, err := b.Change(context.Background(), ownerActor, tgbot.Change{Op: tgbot.OpSite, ID: bad, Value: "two"}); err == nil {
			t.Errorf("%q was taken for a site", bad)
		}
	}
}

// DNS from the chat is a choice among the panel's own providers; the way the queries go, the rules and
// the leak protection stay.
func TestChatChoosesADNSProvider(t *testing.T) {
	s, b := chatServer(t)
	v := b.Config(context.Background())
	if v.DNS.On || len(v.DNS.Offers) == 0 {
		t.Fatalf("%+v", v.DNS)
	}
	change(t, b, tgbot.Change{Op: tgbot.OpDNSUse, Value: v.DNS.Offers[0].ID, Rev: v.DNS.Rev})
	v = b.Config(context.Background())
	if !v.DNS.On || v.DNS.Provider != v.DNS.Offers[0].Name || !v.DNS.LeakProof || v.DNS.Via == "" {
		t.Fatalf("%+v", v.DNS)
	}
	via, servers := v.DNS.Via, len(s.store.Profile().DNS.Servers)
	change(t, b, tgbot.Change{Op: tgbot.OpDNSUse, Value: v.DNS.Offers[2].ID, Rev: v.DNS.Rev})
	v = b.Config(context.Background())
	if v.DNS.Provider != v.DNS.Offers[2].Name || v.DNS.Via != via || len(s.store.Profile().DNS.Servers) != servers {
		t.Fatalf("%+v", v.DNS)
	}
	for _, c := range []tgbot.Change{{Op: tgbot.OpDNSOff}, {Op: tgbot.OpDNSLeak, Value: "off"}} {
		if _, err := b.Change(context.Background(), ownerActor, c); !errors.Is(err, tgbot.ErrWeakens) {
			t.Errorf("%s without a word: %v", c.Op, err)
		}
	}
	if _, err := b.Change(context.Background(), ownerActor, tgbot.Change{Op: tgbot.OpDNSUse, Value: "https:dns.evil.example"}); !errors.Is(err, tgbot.ErrGone) {
		t.Errorf("a provider of the chat's own: %v", err)
	}
	change(t, b, tgbot.Change{Op: tgbot.OpDNSOff, Strong: true})
	if b.Config(context.Background()).DNS.On {
		t.Error("still on")
	}
}

// Nothing the bot is handed carries a key, whatever the page.
func TestChatNeverGetsAKey(t *testing.T) {
	s, b := chatServer(t)
	secrets := []string{tgTestToken}
	if err := s.store.Reconcile(func(p *model.Profile) bool {
		eps := slices.Clone(p.Endpoints)
		for i := range eps {
			key := strings.Repeat(string(rune('p'+i)), 43) + "="
			eps[i].Params = map[string]any{}
			for k, v := range p.Endpoints[i].Params {
				eps[i].Params[k] = v
			}
			eps[i].Params["private_key"] = key
			secrets = append(secrets, key)
		}
		p.Endpoints = eps
		return true
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pre, err := b.ReadImport(ctx, ownerActor, tgbot.ImportSource{Name: "nl.conf", Data: []byte(updateTestConf("198.51.100.30:51820", "S"))})
	if err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, strings.Repeat("S", 43), strings.Repeat("B", 43))
	pending, _ := b.PendingChanges(ctx)
	comps, _ := b.Components(ctx)
	raw, _ := json.Marshal([]any{b.Access(), b.Config(ctx), pre, pending, comps, b.FoundTunnels(ctx), b.Journal(0)})
	for _, x := range secrets {
		if strings.Contains(string(raw), x[:20]) {
			t.Errorf("%s… reached the chat", x[:6])
		}
	}
}

// Errors can quote the line of a file that could not be read; the chat's history is kept by Telegram.
func TestChatWordsHideSecrets(t *testing.T) {
	for in, secret := range map[string]string{
		"cannot parse vless://8a3f9a52-1f1b-4c44-9a55-0a1b2c3d4e5f@h.example:443?pbk=short&sid=ab12": "8a3f9a52",
		"bad line: PrivateKey = " + strings.Repeat("k", 43) + "=":                                    "kkkkkkkk",
		"ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@h.example:8388 is not valid":                               "YWVzLTI1",
		"trojan://hunter2@h.example:443":                                                             "hunter2",
		"see https://sub.example/link?token=abc123&x=1":                                              "abc123",
		"uuid 8a3f9a52-1f1b-4c44-9a55-0a1b2c3d4e5f is unknown":                                       "0a1b2c3d4e5f",
		"hysteria2://p%40ss@h.example/?obfs-password=zzz9":                                           "zzz9",
	} {
		if out := chatWords(in); strings.Contains(out, secret) {
			t.Errorf("%q still says %q", in, secret)
		}
	}
	const plain = "198.51.100.10:51820 does not answer: the connection «Home NL» stays off (sing-box 1.13.14)"
	if chatWords(plain) != plain {
		t.Errorf("an ordinary sentence came out as %q", chatWords(plain))
	}
}

func readFile(t *testing.T, b tgBackend, name, text string) tgbot.ImportPreview {
	t.Helper()
	pre, err := b.ReadImport(context.Background(), ownerActor, tgbot.ImportSource{Name: name, Data: []byte(text)})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return pre
}

// A file becomes a connection the way the panel's own import makes one, and only after the yes.
func TestChatImportsAFile(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	before := s.store.Gen()
	pre := readFile(t, b, "Berlin.conf", updateTestConf("198.51.100.30:51820", "S"))
	if s.store.Gen() != before {
		t.Fatal("the preview saved something")
	}
	if len(pre.Items) != 1 || pre.Items[0].Name != "Berlin" || pre.Items[0].Server != "198.51.100.30:51820" || pre.Items[0].Have != "" || pre.SameHost != "" || pre.Ticket == "" {
		t.Fatalf("%+v", pre)
	}
	res, err := b.SaveImport(ctx, ownerActor, pre.Ticket, "")
	if err != nil || res.Added != 1 || len(res.IDs) != 1 || res.Names[0] != "Berlin" {
		t.Fatalf("%+v %v", res, err)
	}
	p := s.store.Profile()
	if e := p.EndpointByID(res.IDs[0]); e == nil || e.Server != "198.51.100.30" || e.Origin != "" {
		t.Fatalf("%+v", e)
	}
	if _, err := b.SaveImport(ctx, ownerActor, pre.Ticket, ""); !errors.Is(err, tgbot.ErrTicket) {
		t.Errorf("a ticket was good twice: %v", err)
	}
	if again := readFile(t, b, "x.conf", updateTestConf("198.51.100.30:51820", "S")); again.Items[0].Have != "Berlin" {
		t.Errorf("the same file again: %+v", again)
	}
}

// Several connections can become a "fastest" group in the same step.
func TestChatImportMakesAGroup(t *testing.T) {
	s, b := chatServer(t)
	links := "trojan://one@198.51.100.41:443#First\ntrojan://two@198.51.100.42:443#Second\nnot a link at all\n"
	pre := readFile(t, b, "links.txt", links)
	if pre.Total != 2 || len(pre.Items) != 2 {
		t.Fatalf("%+v", pre)
	}
	res, err := b.SaveImport(context.Background(), ownerActor, pre.Ticket, "Fastest")
	if err != nil {
		t.Fatal(err)
	}
	p := s.store.Profile()
	g := p.GroupByID(res.Group)
	if res.Added != 2 || g == nil || g.Name != "Fastest" || g.Type != model.GroupURLTest || len(g.Members) == 0 && len(res.Off) == 0 {
		t.Fatalf("%+v %+v", res, g)
	}
}

// A ticket belongs to the chat that sent the file, for ten minutes, and holds the keys in memory alone.
func TestChatImportTicket(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	if err := s.UpdateTelegram(func(tg *config.Telegram) error {
		tg.Chats = append(tg.Chats, config.TelegramChat{ID: 7004, Name: "Alice", Role: config.TelegramOwner})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	other := tgbot.Actor{Chat: 7004, User: 7004, Name: "Alice"}
	pre := readFile(t, b, "a.conf", updateTestConf("198.51.100.30:51820", "S"))
	if _, err := b.SaveImport(ctx, other, pre.Ticket, ""); !errors.Is(err, tgbot.ErrTicket) {
		t.Errorf("another owner's ticket: %v", err)
	}
	if _, err := b.PreviewReplace(ctx, other, pre.Ticket, "one"); !errors.Is(err, tgbot.ErrTicket) {
		t.Errorf("another owner's ticket compared: %v", err)
	}
	next := readFile(t, b, "b.conf", updateTestConf("198.51.100.31:51820", "S"))
	if len(s.tgConf.imports) != 1 {
		t.Errorf("a chat keeps %d files in memory", len(s.tgConf.imports))
	}
	if _, err := b.SaveImport(ctx, ownerActor, pre.Ticket, ""); !errors.Is(err, tgbot.ErrTicket) {
		t.Errorf("the file before last: %v", err)
	}
	s.tgConf.mu.Lock()
	x := s.tgConf.imports[next.Ticket]
	x.until = time.Now().Add(-time.Second)
	s.tgConf.imports[next.Ticket] = x
	s.tgConf.mu.Unlock()
	if _, err := b.SaveImport(ctx, ownerActor, next.Ticket, ""); !errors.Is(err, tgbot.ErrTicket) || len(s.tgConf.imports) != 0 {
		t.Errorf("a ticket after its time: %v, %d kept", err, len(s.tgConf.imports))
	}
	last := readFile(t, b, "c.conf", updateTestConf("198.51.100.32:51820", "S"))
	b.DropImport(last.Ticket)
	if len(s.tgConf.imports) != 0 {
		t.Error("a dropped file is still in memory")
	}
	err := filepath.WalkDir(s.config().DataDir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if raw, _ := os.ReadFile(path); strings.Contains(string(raw), strings.Repeat("S", 43)) {
				t.Errorf("the file's key is on the disk, in %s", d.Name())
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestChatImportRefuses(t *testing.T) {
	_, b := chatServer(t)
	ctx := context.Background()
	big := make([]byte, importFileMax+1)
	for name, src := range map[string]tgbot.ImportSource{
		"too large": {Data: big}, "nothing in it": {Data: []byte("hello")}, "empty": {}, "binary": {Data: []byte{0, 1, 2, 255}},
		"not a web address": {URL: "file:///etc/passwd"}, "no peer": {Data: []byte("[Interface]\nPrivateKey = " + strings.Repeat("S", 43) + "=\n")},
	} {
		_, err := b.ReadImport(ctx, ownerActor, src)
		var de *tgbot.DaemonError
		if !errors.As(err, &de) {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(de.Message, "SSSSSSSS") {
			t.Errorf("%s: the refusal quotes the key: %s", name, de.Message)
		}
	}
}

// A subscription is fetched by the client of the panel's own page, which reaches no address of the home
// network, and its link never comes back in what the chat is shown.
func TestChatSubscription(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		_, _ = fmt.Fprint(w, "trojan://one@198.51.100.41:443#First\ntrojan://two@198.51.100.42:443#Second\n")
	}))
	defer srv.Close()
	link := srv.URL + "/s/secretpath"

	s.allowInternalFetch = false
	_, err := b.ReadImport(ctx, ownerActor, tgbot.ImportSource{URL: link})
	var de *tgbot.DaemonError
	if !errors.As(err, &de) || asked != 0 || strings.Contains(de.Message, "secretpath") {
		t.Fatalf("an address inside the network: %v (asked %d times)", err, asked)
	}
	s.allowInternalFetch = true
	pre, err := b.ReadImport(ctx, ownerActor, tgbot.ImportSource{URL: link})
	if err != nil || pre.Total != 2 {
		t.Fatalf("%+v %v", pre, err)
	}
	if raw, _ := json.Marshal(pre); strings.Contains(string(raw), "secretpath") {
		t.Errorf("the link came back: %s", raw)
	}
	if cfg := s.config(); len(cfg.SubList()) != 0 && cfg.SubList()[0].URL == link {
		t.Error("the preview stored the subscription")
	}
	res, err := b.SaveImport(ctx, ownerActor, pre.Ticket, "Provider")
	if err != nil || res.Added != 2 || res.GroupName != "Provider" {
		t.Fatalf("%+v %v", res, err)
	}
	if asked != 1 {
		t.Errorf("the subscription was asked for %d times: what is saved is not what was shown", asked)
	}
	p := s.store.Profile()
	for _, id := range res.IDs {
		if e := p.EndpointByID(id); e.Origin == "" || subscriptionOwns(s.config(), *e) == "" {
			t.Errorf("%s does not belong to the subscription: %+v", id, e.Origin)
		}
	}
}

// The button of a provider's page made for an app is a subscription in the chat as in the panel, and the
// page's own address is said to be one.
func TestChatReadsAnAppLink(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/page" {
			_, _ = fmt.Fprint(w, "<!DOCTYPE html><title>VPN</title>")
			return
		}
		_, _ = fmt.Fprint(w, "trojan://one@198.51.100.41:443#First\ntrojan://two@198.51.100.42:443#Second\n")
	}))
	defer srv.Close()
	pre, err := b.ReadImport(ctx, ownerActor, tgbot.ImportSource{Data: []byte("happ://add/" + srv.URL + "/s")})
	if err != nil || pre.Total != 2 {
		t.Fatalf("%+v %v", pre, err)
	}
	if _, err := b.SaveImport(ctx, ownerActor, pre.Ticket, ""); err != nil || s.config().Subscription.URL != srv.URL+"/s" {
		t.Fatalf("%v, stored %q", err, s.config().Subscription.URL)
	}
	if pre, err := b.ReadImport(ctx, ownerActor, tgbot.ImportSource{Data: []byte("happ://add/trojan://pw@198.51.100.43:443#Berlin")}); err != nil || pre.Total != 1 || pre.Items[0].Name != "Berlin" {
		t.Fatalf("one connection: %+v %v", pre, err)
	}
	for src, want := range map[*tgbot.ImportSource]error{{URL: srv.URL + "/page"}: errSubWebPage, {Data: []byte("happ://crypt4/AAAABBBB")}: errors.New("this link is encrypted for one app only")} {
		var de *tgbot.DaemonError
		if _, err := b.ReadImport(ctx, ownerActor, *src); !errors.As(err, &de) || !strings.Contains(de.Message, want.Error()) {
			t.Errorf("%s%s: %v", src.URL, src.Data, err)
		}
	}
}

// New keys from a file go into the connection that is there, and its groups and lists stay.
func TestChatReplacesAConnectionFromAFile(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	pre := readFile(t, b, "new.conf", updateTestConf("198.51.100.10:51820", "N"))
	if pre.SameHost != "one" || pre.SameName != "ONE" {
		t.Fatalf("%+v", pre)
	}
	r, err := b.PreviewReplace(ctx, ownerActor, pre.Ticket, "one")
	if err != nil || r.Rev == "" || r.Unchanged {
		t.Fatalf("%+v %v", r, err)
	}
	if err := b.SaveReplace(ctx, ownerActor, pre.Ticket, "one", "old"); !errors.Is(err, tgbot.ErrStale) {
		t.Errorf("a comparison with something else: %v", err)
	}
	if r.Problem == "" {
		if err := b.SaveReplace(ctx, ownerActor, pre.Ticket, "one", r.Rev); err != nil {
			t.Fatal(err)
		}
	}
	p := s.store.Profile()
	e := p.EndpointByID("one")
	if e.Name != "ONE" || e.Params["private_key"] != strings.Repeat("N", 43)+"=" || !slices.Contains(p.GroupByID("held").Members, "one") {
		t.Errorf("%+v", e)
	}
}

func TestChatSeesAndUndoesPendingChanges(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	desired, err := s.captureDesiredSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if rows, _ := b.PendingChanges(ctx); rows != nil {
		t.Errorf("nothing was applied yet, so nothing is pending: %+v", rows)
	}
	s.recordApplied(true, &appliedRevision{Rev: desired.DesiredRev, At: 1, Desired: &appliedDesired{Profile: desired.Profile, Config: desired.Config}, Materialization: applyhealth_demoMaterialization()})
	change(t, b, tgbot.Change{Op: tgbot.OpConnRename, ID: "two", Value: "Second"})
	change(t, b, tgbot.Change{Op: tgbot.OpListAdd, ID: "free", Values: []string{"tv.example"}})
	done := change(t, b, tgbot.Change{Op: tgbot.OpListNew, Name: "New", Value: "open", Values: []string{"a.example"}})
	rows, err := b.PendingChanges(ctx)
	if err != nil || len(rows) != 3 {
		t.Fatalf("%+v %v", rows, err)
	}
	for _, r := range rows {
		if !r.CanUndo || r.Name == "" || r.Kind != "endpoint" && r.Kind != "list" {
			t.Errorf("%+v", r)
		}
	}
	i := slices.IndexFunc(rows, func(r tgbot.PendingChange) bool { return r.Kind == "endpoint" })
	change(t, b, tgbot.Change{Op: tgbot.OpUndo, ID: rows[i].ID, Kind: rows[i].Kind})
	p := s.store.Profile()
	if p.EndpointByID("two").Name != "TWO" || p.RoutingListByID(done.ID) == nil {
		t.Error("one Undo did not undo one change")
	}
	change(t, b, tgbot.Change{Op: tgbot.OpUndoAll, Strong: true})
	p = s.store.Profile()
	if p.RoutingListByID(done.ID) != nil || !slices.Equal(p.RoutingListByID("free").Manual, []string{"video.example"}) {
		t.Errorf("%+v", p.RoutingLists)
	}
}

// An undo may take away the kill switch that was the change, and the page it is on may be an old one.
func TestChatAsksBeforeAnUndoThatWeakens(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	applied := func(rev string) {
		t.Helper()
		desired, err := s.captureDesiredSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		s.recordApplied(true, &appliedRevision{Rev: rev, At: 1, Desired: &appliedDesired{Profile: desired.Profile, Config: desired.Config}, Materialization: applyhealth_demoMaterialization()})
	}
	pending := func() tgbot.PendingChange {
		t.Helper()
		rows, err := b.PendingChanges(ctx)
		if err != nil || len(rows) != 1 || rows[0].Rev == "" {
			t.Fatalf("%+v %v", rows, err)
		}
		return rows[0]
	}
	applied("first")
	change(t, b, tgbot.Change{Op: tgbot.OpGroupKill, ID: "open", Value: "on"})
	row := pending()
	for _, c := range []tgbot.Change{{Op: tgbot.OpUndo, ID: row.ID, Kind: row.Kind, Rev: row.Rev}, {Op: tgbot.OpUndoAll, Rev: row.Rev}} {
		if _, err := b.Change(ctx, ownerActor, c); !errors.Is(err, tgbot.ErrWeakens) {
			t.Errorf("%s took a kill switch away without a word: %v", c.Op, err)
		}
	}
	applied("second") // applied from the panel meanwhile
	change(t, b, tgbot.Change{Op: tgbot.OpGroupKill, ID: "open", Value: "off", Strong: true})
	if _, err := b.Change(ctx, ownerActor, tgbot.Change{Op: tgbot.OpUndoAll, Rev: row.Rev, Strong: true}); !errors.Is(err, tgbot.ErrStale) {
		t.Errorf("an undo from an old page: %v", err)
	}
	now := pending()
	change(t, b, tgbot.Change{Op: tgbot.OpUndo, ID: now.ID, Kind: now.Kind, Rev: now.Rev})
	if p := s.store.Profile(); !p.GroupByID("open").KillSwitch {
		t.Error("the undo did not bring the kill switch back")
	}
}

func TestChatDoctor(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	r, err := b.Doctor(ctx, "video.example")
	if err != nil || r.List != "Free" || r.ListID != "free" || r.Now.ID != "open" || r.Direct != tgbot.ReachBlocked || r.Tunnel != tgbot.ReachOK {
		t.Fatalf("the demo: %+v %v", r, err)
	}
	for _, bad := range []string{"", "a b", "x", "http://a.example/", "a.example;reboot", "192.168.200.1", "127.0.0.1", "fd00::1", "100.64.0.1"} {
		if _, err := b.Doctor(ctx, bad); err == nil {
			t.Errorf("%q was looked up", bad)
		}
	}
	for want, probe := range map[tgbot.Reach]netdiag.Reach{
		tgbot.ReachOK: {Reachable: true, Status: 200}, tgbot.ReachRefused: {Reachable: true, Status: 451}, tgbot.ReachNoName: {Err: "cannot resolve x"},
		tgbot.ReachBlocked: {Err: "unreachable via this exit"}, tgbot.ReachUnknown: {Err: "refusing to probe an internal address"},
	} {
		if got := reachOf(probe); got != want {
			t.Errorf("%+v = %q, want %q", probe, got, want)
		}
	}
	for i := 0; i < chatLooksPerHour; i++ {
		s.takeChatLook(time.Now())
	}
	if r, err := b.Doctor(ctx, "video.example"); err != nil || r.Limited == "" || r.Direct != tgbot.ReachUnknown || r.List != "Free" {
		t.Errorf("past the hour's limit: %+v %v", r, err)
	}
}

func TestChatComponents(t *testing.T) {
	_, b := chatServer(t)
	ctx := context.Background()
	for id, version := range map[string]string{"nothing": "1.0.0", "../sing-box": "1.0.0"} {
		if err := b.InstallComponent(ctx, ownerActor, id, version); err == nil {
			t.Errorf("%s %s was installed", id, version)
		}
	}
}

// The journal survives a restart, stays small, and holds no secret.
func TestChatJournal(t *testing.T) {
	s, b := chatServer(t)
	b.Record(tgbot.JournalEntry{Chat: chatOwner, Who: "Sam", Op: "import", What: "Berlin", Err: "bad key " + strings.Repeat("k", 43) + "="})
	for i := 0; i < 400; i++ {
		b.Record(tgbot.JournalEntry{Chat: chatOwner, Who: "Sam", Op: "conn.off", What: fmt.Sprintf("Connection %d %s", i, strings.Repeat("ж", 60))})
	}
	path := filepath.Join(s.config().DataDir, chatJournalName)
	fi, err := os.Stat(path)
	if err != nil || fi.Size() > chatJournalMax {
		t.Fatalf("%v %v", fi, err)
	}
	got := b.Journal(3)
	if len(got) != 3 || !strings.HasPrefix(got[0].What, "Connection 399") || len(b.Journal(0)) > chatJournalKeep {
		t.Fatalf("%+v", got)
	}
	s.tgConf.journal, s.tgConf.read = nil, false
	if again := b.Journal(1); len(again) != 1 || !strings.HasPrefix(again[0].What, "Connection 399") {
		t.Errorf("after a restart: %+v", again)
	}
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(`{"at":"2026-`)
	_ = f.Close()
	s.tgConf.journal, s.tgConf.read = nil, false
	b.Record(tgbot.JournalEntry{Chat: chatOwner, Who: "Sam", Op: "keep"})
	s.tgConf.journal, s.tgConf.read = nil, false
	if again := b.Journal(1); len(again) != 1 || again[0].Op != "keep" {
		t.Errorf("after a line a power cut broke: %+v", again)
	}
	w := tgDo(t, s, http.MethodGet, "/api/telegram/actions", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"keep"`) || strings.Contains(w.Body.String(), "kkkkkkkk") {
		t.Errorf("%d %.300s", w.Code, w.Body)
	}
}

// The PIN is kept as a slow hash, never comes back, and is not an API token's to set.
func TestTelegramPIN(t *testing.T) {
	s, path := tgServerAt(t)
	for _, bad := range []string{"123", "123456789", "12a4", "1 23"} {
		if w := tgDo(t, s, http.MethodPut, "/api/telegram", `{"pin":"`+bad+`"}`); w.Code != http.StatusBadRequest {
			t.Errorf("PIN %q = %d", bad, w.Code)
		}
	}
	w := tgDo(t, s, http.MethodPut, "/api/telegram", `{"pin":"482913","control":"basic"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"has_pin":true`) || !strings.Contains(w.Body.String(), `"control":"basic"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	hash := s.Telegram().PINHash
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("kept as %.10s…", hash)
	}
	b := tgBackend{s}
	if !b.CheckPIN(context.Background(), "482913") || b.CheckPIN(context.Background(), "482914") || b.CheckPIN(context.Background(), "") {
		t.Error("the PIN is compared wrong")
	}
	for _, target := range []string{"/api/telegram", "/api/config", "/api/config/export"} {
		if r := tgDo(t, s, http.MethodGet, target, ""); strings.Contains(r.Body.String(), hash[10:]) {
			t.Errorf("%s returned the PIN's hash", target)
		}
	}
	if w := tgDo(t, s, http.MethodPut, "/api/telegram", `{"digest":"09:00"}`); w.Code != http.StatusOK || s.Telegram().PINHash != hash || s.Telegram().Control != "basic" {
		t.Error("a save that says nothing about the PIN changed it")
	}
	if raw, _ := os.ReadFile(path); !strings.Contains(string(raw), "pin_hash") || strings.Contains(string(raw), "482913") {
		t.Error("the PIN is not on the disk as a hash")
	}
	byToken := func(body string) int {
		r := httptest.NewRequest(http.MethodPut, "/api/telegram", strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), authPrincipalContextKey{}, apiTokenPrincipal+"x"))
		w := httptest.NewRecorder()
		s.handleTelegramPut(w, r)
		return w.Code
	}
	for body, want := range map[string]int{`{"pin":"1111"}`: 403, `{"clear_pin":true}`: 403, `{"control":""}`: 403, `{"control":"basic"}`: 200} {
		if got := byToken(body); got != want {
			t.Errorf("an API token's %s = %d, want %d", body, got, want)
		}
	}
	tgDo(t, s, http.MethodPut, "/api/telegram", `{"clear_pin":true,"control":""}`)
	if s.Telegram().PINHash != "" || s.Telegram().Control != "" {
		t.Error("not cleared")
	}
	if w := tgDo(t, s, http.MethodPut, "/api/telegram", `{"control":"everything"}`); w.Code != http.StatusBadRequest {
		t.Errorf("an unknown control = %d", w.Code)
	}
}

// "Undo everything" is about the changes on the page: one saved in the panel meanwhile is not lost with them.
func TestChatUndoLeavesWhatItNeverShowed(t *testing.T) {
	s, b := chatServer(t)
	ctx := context.Background()
	desired, err := s.captureDesiredSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	s.recordApplied(true, &appliedRevision{Rev: desired.DesiredRev, At: 1, Desired: &appliedDesired{Profile: desired.Profile, Config: desired.Config}, Materialization: applyhealth_demoMaterialization()})
	change(t, b, tgbot.Change{Op: tgbot.OpConnRename, ID: "two", Value: "Second"})
	rows, err := b.PendingChanges(ctx)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%+v %v", rows, err)
	}
	if err := s.store.Reconcile(func(p *model.Profile) bool { p.Endpoints[0].Name = "By the panel"; return true }); err != nil {
		t.Fatal(err)
	}
	for _, c := range []tgbot.Change{{Op: tgbot.OpUndoAll, Rev: rows[0].Rev, Strong: true}, {Op: tgbot.OpUndo, ID: rows[0].ID, Kind: rows[0].Kind, Rev: rows[0].Rev, Strong: true}} {
		if _, err := b.Change(ctx, ownerActor, c); !errors.Is(err, tgbot.ErrStale) {
			t.Errorf("%s: %v", c.Op, err)
		}
	}
	if p := s.store.Profile(); p.Endpoints[0].Name != "By the panel" || p.EndpointByID("two").Name != "Second" {
		t.Errorf("%+v", p.Endpoints)
	}
	if rows, _ = b.PendingChanges(ctx); len(rows) != 2 {
		t.Fatalf("%+v", rows)
	}
	change(t, b, tgbot.Change{Op: tgbot.OpUndoAll, Rev: rows[0].Rev, Strong: true})
	if p := s.store.Profile(); p.Endpoints[0].Name != "ONE" || p.EndpointByID("two").Name != "TWO" {
		t.Errorf("%+v", p.Endpoints)
	}
}

// The chat's backup does not carry the panel's certificate: its key would let whoever reads the chat pass for the panel.
func TestChatBackupLeavesThePanelsKeyOut(t *testing.T) {
	s, _ := backup_newServer(t)
	good := goodOwnPair(t)
	certPEM, keyPEM, leaf, err := parsePanelOwnPair(good.cert+good.caPEM, good.key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.installPanelOwn(certPEM, keyPEM, leaf); err != nil {
		t.Fatal(err)
	}
	if s.buildBackupBundle().PanelTLS == nil {
		t.Fatal("the panel's own backup has none either")
	}
	_, data, err := tgBackend{s}.Backup(context.Background(), asOwner(s))
	if err != nil || strings.Contains(string(data), "panel_tls\"") || !strings.Contains(string(data), "\"profile\"") {
		t.Fatalf("%v: %.300s", err, data)
	}
}

// What one message or file consists of decides whether an address in it is what was sent.
func TestChatTakesALinkOutOfAMessageNotOutOfAFile(t *testing.T) {
	inner := "https://prov.example/token"
	for _, tc := range []struct{ name, text, want string }{
		{"", "happ://add/" + inner, "happ://add/" + inner},
		{"", "Your subscription:\nhapp://add/" + inner + "\nThank you", "happ://add/" + inner},
		{"", "vless://a@b.example:1 and vless://c@d.example:2", ""},
		{"nl.conf", " happ://add/" + inner + "\n", "happ://add/" + inner},
		{"clash.yaml", "# https://conv.example/sub?target=clash&url=https%3A%2F%2Fprov.example%2Ftoken&insert=false\nproxies: []\n", ""},
		{"", strings.Repeat("a", 9<<10), ""},
	} {
		if got := loneLink(tgbot.ImportSource{Name: tc.name, Data: []byte(tc.text)}); got != tc.want {
			t.Errorf("%s %.40q: %q", tc.name, tc.text, got)
		}
	}
}
