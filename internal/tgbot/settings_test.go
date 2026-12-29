package tgbot

import (
	"errors"
	"strings"
	"testing"
)

func (h *harness) open(chat int64, addr string) string {
	h.t.Helper()
	h.pressOn(chat, chat, 99, cbPage+addr)
	text, _, _ := h.shown()
	return text
}

func (h *harness) lastChange() Change {
	h.t.Helper()
	if len(h.be.made) == 0 {
		h.t.Fatal("nothing was changed")
	}
	return h.be.made[len(h.be.made)-1]
}

func TestSettingsMenu(t *testing.T) {
	h, _ := configHarness(t)
	h.sendText(500, "/settings")
	text, _, _ := h.shown()
	for _, want := range []string{"Connections on: 1 of 2", "Lists on: 1 of 2", "Everything else: past the VPN", "No PIN:"} {
		if !strings.Contains(text, want) {
			t.Fatalf("lacks %q:\n%s", want, text)
		}
	}
	h.be.pin, h.be.conf.Pending = "4711", true
	if text = h.open(500, "menu"); strings.Contains(text, "No PIN") || !strings.Contains(text, "not applied yet") {
		t.Fatalf("got %s", text)
	}
	h.button("Test the changes")
	h.button("Continue the setup")
}

// Every page of the settings opens, in every language, and none is empty.
func TestEveryPageOpens(t *testing.T) {
	h, _ := configHarness(t)
	h.be.catalog = samplePresets()
	h.be.pending = []PendingChange{{ID: "nl", Kind: "endpoint", Name: "NL", What: "changed", Fields: []string{"Name"}, Before: "A", After: "B", CanUndo: true}}
	h.be.comps = []Component{{ID: "sing-box", Name: "sing-box", Installed: "1.13.0", Latest: "1.13.1"}, {ID: "xray", Name: "Xray"}}
	h.be.found = []FoundTunnel{{ID: "Wireguard1", Name: "Office", Kind: "wireguard"}}
	r := h.bot.refs.ref
	for _, lang := range Languages {
		h.st.t.Chats[0].Lang = lang
		for _, addr := range []string{"menu", "conns:0", "conn:" + r("nl"), "conn:" + r("de"), "lists:0", "list:" + r("video"), "own:" + r("video") + ":0",
			"via:l:" + r("video"), "via:s:" + r("example.com"), "via:p:" + r("video-sites"), "via:d:-", "groups:0", "group:" + r("grp"), "members:" + r("grp") + ":0",
			"dns", "changes:0", "comps", "cats", "cat:0:0", "log:0", "setup", "setup:sites", "setup:dns", "add"} {
			text := h.open(500, addr)
			_, kb, _ := h.shown()
			if len(text) < 10 || len(kb) == 0 || strings.Contains(text, "%!") || strings.Contains(text, T(lang, "cf.gone")) {
				t.Errorf("%s %s: %q %+v", lang, addr, text, kb)
			}
			for _, row := range kb {
				for _, b := range row {
					if b.Text == "" || len(b.CallbackData) > 64 || strings.Contains(b.Text, "%!") {
						t.Errorf("%s %s: button %+v", lang, addr, b)
					}
				}
			}
		}
	}
	// An address nobody has: the menu, with a word about it.
	if text := h.open(500, "conn:"+r("nobody")); !strings.Contains(text, T(h.st.t.Chats[0].Lang, "cf.gone")) {
		t.Fatalf("got %s", text)
	}
}

func samplePresets() []Preset {
	return []Preset{
		{ID: "video-sites", Name: "Video sites", Category: "Media", Suggest: "proxy", Popular: 1},
		{ID: "ads", Name: "Ads", Category: "Privacy", Suggest: "block", Popular: 2},
		{ID: "games", Name: "Games", Category: "Media", Suggest: "proxy", NeedsCore: true, Popular: 3},
	}
}

func TestConnectionChanges(t *testing.T) {
	h, _ := configHarness(t)
	nl := h.bot.refs.ref("nl")
	h.open(500, "conn:"+nl)
	h.tap(500, "Switch off")
	if c := h.lastChange(); c.Op != OpConnOff || c.ID != "nl" || c.Rev != "r1" {
		t.Fatalf("change %+v", c)
	}
	if text, _, _ := h.shown(); !strings.Contains(text, "✅ Connection switched off «NL»") {
		t.Fatalf("got %s", text)
	}
	h.open(500, "conn:"+nl)
	h.tap(500, "Rename")
	h.sendText(500, "  Travel   box ")
	if c := h.lastChange(); c.Op != OpConnRename || c.Value != "Travel box" || c.ID != "nl" {
		t.Fatalf("change %+v", c)
	}
	h.open(500, "conn:"+nl)
	h.tap(500, "Delete")
	if n := len(h.be.made); n != 2 {
		t.Fatal("deleted without a question")
	}
	h.tap(500, "Yes")
	if c := h.lastChange(); c.Op != OpConnDelete || c.Rev != "r1" {
		t.Fatalf("change %+v", c)
	}
}

func TestSitesOfAList(t *testing.T) {
	h, _ := configHarness(t)
	video := h.bot.refs.ref("video")
	h.open(500, "list:"+video)
	h.tap(500, "Add sites")
	h.sendText(500, "https://www.example.org/watch, *.example.net 192.0.2.17/24; what?!")
	c := h.lastChange()
	if c.Op != OpListAdd || strings.Join(c.Values, " ") != "www.example.org example.net 192.0.2.0/24" {
		t.Fatalf("change %+v", c)
	}
	if s := h.sent(); !strings.Contains(s[len(s)-1], "Not recognised: what?!") {
		t.Fatalf("said %q", s[len(s)-1])
	}
	h.open(500, "own:"+video+":0")
	h.tap(500, "example.com")
	if c := h.lastChange(); c.Op != OpListDrop || c.Value != "example.com" {
		t.Fatalf("change %+v", c)
	}
	h.open(500, "via:l:"+video)
	h.tap(500, "Fast")
	if c := h.lastChange(); c.Op != OpListVia || c.Value != "grp" || c.Rev != "l1" {
		t.Fatalf("change %+v", c)
	}
	// A list of one's own: the sites first, then where they go.
	h.open(500, "lists:0")
	h.tap(500, "My own sites")
	h.sendText(500, "example.org")
	h.tap(500, "NL")
	if c := h.lastChange(); c.Op != OpListNew || c.Value != "nl" || c.Values[0] != "example.org" || c.Name == "" {
		t.Fatalf("change %+v", c)
	}
}

func TestGroupChanges(t *testing.T) {
	h, _ := configHarness(t)
	grp := h.bot.refs.ref("grp")
	h.open(500, "members:"+grp+":0")
	h.tap(500, "⬜ DE")
	if c := h.lastChange(); c.Op != OpGroupAdd || c.ID != "grp" || c.Value != "de" || c.Rev != "g1" {
		t.Fatalf("change %+v", c)
	}
	h.open(500, "members:"+grp+":0")
	h.tap(500, "✅ NL")
	if c := h.lastChange(); c.Op != OpGroupDrop || c.Value != "nl" {
		t.Fatalf("change %+v", c)
	}
	h.open(500, "group:"+grp)
	h.tap(500, "in order")
	if c := h.lastChange(); c.Op != OpGroupMode || c.Value != ModeOrder {
		t.Fatalf("change %+v", c)
	}
}

func TestReadyMadeLists(t *testing.T) {
	h, _ := configHarness(t)
	h.be.catalog = samplePresets()
	h.open(500, "cats")
	h.tap(500, "Media")
	h.tap(500, "Video sites") // two destinations: asked which
	h.tap(500, "Fast")
	if c := h.lastChange(); c.Op != OpListPreset || c.ID != "video-sites" || c.Value != "grp" {
		t.Fatalf("change %+v", c)
	}
	h.open(500, "cat:1:0")
	h.tap(500, "Ads") // blocks: nothing to ask
	if c := h.lastChange(); c.ID != "ads" || c.Value != "block" {
		t.Fatalf("change %+v", c)
	}
	h.be.conf.Core = false
	if text := h.open(500, "cats"); !strings.Contains(text, "1 more ready-made lists need sing-box") {
		t.Fatalf("got %s", text)
	}
}

func TestDNSFromTheChat(t *testing.T) {
	h, _ := configHarness(t)
	h.open(500, "dns")
	h.tap(500, "Quad9")
	if c := h.lastChange(); c.Op != OpDNSUse || c.Value != "quad9" || c.Rev != "n1" {
		t.Fatalf("change %+v", c)
	}
	h.be.conf.DNS.On, h.be.conf.DNS.Provider = true, "Quad9"
	h.open(500, "dns")
	h.tap(500, "Switch off")
	h.tap(500, "Yes")
	if c := h.lastChange(); c.Op != OpDNSOff {
		t.Fatalf("change %+v", c)
	}
}

func TestChangesCanBeUndone(t *testing.T) {
	h, _ := configHarness(t)
	h.be.pending = []PendingChange{{ID: "nl", Kind: "endpoint", Name: "NL", What: "changed", CanUndo: true}, {ID: "x", Kind: "list", Name: "Gone", What: "removed", CanUndo: true},
		{ID: "g", Kind: "group", Name: "Fast", What: "changed", Fields: []string{"Kill switch"}, Before: "Off", After: "On", CanUndo: true}}
	h.open(500, "changes:0")
	if text, _, _ := h.shown(); !strings.Contains(text, "kill switch off → on") {
		t.Fatalf("a kill switch by another name: %s", text)
	}
	h.tap(500, "↩️ 2")
	if c := h.lastChange(); c.Op != OpUndo || c.ID != "x" || c.Kind != "list" {
		t.Fatalf("change %+v", c)
	}
	h.open(500, "changes:0")
	h.tap(500, "Undo all")
	h.tap(500, "Yes")
	if c := h.lastChange(); c.Op != OpUndoAll {
		t.Fatalf("change %+v", c)
	}
}

func TestComponentsFromTheChat(t *testing.T) {
	h, _ := configHarness(t)
	h.be.comps = []Component{{ID: "sing-box", Name: "sing-box", Installed: "1.13.0", Latest: "1.13.1"}, {ID: "xray", Name: "Xray", Installed: "26.1.1", Latest: "26.2.0", Package: "opkg"}, {ID: "mihomo", Name: "Mihomo", Latest: "1.20.0"}}
	h.open(500, "comps")
	if _, ok := h.find("Xray"); ok {
		t.Fatal("a component the package manager owns was offered")
	}
	h.button("Mihomo")
	h.tap(500, "sing-box")
	if len(h.be.compsIn) != 0 {
		t.Fatal("installed without a question")
	}
	h.tap(500, "Yes")
	if len(h.be.compsIn) != 1 || h.be.compsIn[0] != "sing-box 1.13.1" {
		t.Fatalf("installed %v", h.be.compsIn)
	}
}

// The setup from nothing: each step follows from the configuration, so it can be left and taken up.
func TestSetupFromNothing(t *testing.T) {
	h, _ := configHarness(t)
	h.be.conf = ConfigView{Known: true, Core: true, DNS: sampleConfig().DNS}
	h.be.catalog = samplePresets()
	h.sendText(500, "/setup")
	if text, _, _ := h.shown(); !strings.Contains(text, "▶️ A connection") {
		t.Fatalf("step 1: %s", text)
	}
	h.sendFile(500, "travel.conf", []byte(confFile))
	h.tap(500, "✅ Add")
	if text, _, _ := h.shown(); !strings.Contains(text, "✅ A connection") || !strings.Contains(text, "▶️ What goes through it") {
		t.Fatalf("step 2: %s", text)
	}
	h.tap(500, "Video sites")
	if c := h.lastChange(); c.Op != OpListPreset || c.Value != "travel" {
		t.Fatalf("change %+v", c)
	}
	h.be.conf.Lists = []ListItem{{ID: "v", Name: "Video sites", Enabled: true, Via: RouteTo{ID: "travel", Name: "Travel"}}}
	h.open(500, "setup:sites")
	h.tap(500, "Next")
	if text, _, _ := h.shown(); !strings.Contains(text, "▶️ DNS") {
		t.Fatalf("step 3: %s", text)
	}
	h.tap(500, "Skip")
	if text, _, _ := h.shown(); !strings.Contains(text, "▶️ A test") {
		t.Fatalf("step 4: %s", text)
	}
	if b := h.button("Test the changes"); b.CallbackData != cbAsk+actApply {
		t.Fatalf("the test is not the bot's own test Apply: %+v", b)
	}
	// Left here; meanwhile it was applied and kept in the panel.
	h.be.conf.Applied, h.be.conf.Pending = true, false
	if text := h.open(500, "setup"); !strings.Contains(text, "Everything is set up") {
		t.Fatalf("done: %s", text)
	}
}

func TestANewOwnerIsOfferedTheSetup(t *testing.T) {
	h := newHarness(t)
	h.be.conf = ConfigView{Known: true}
	code, _ := h.bot.gate.NewCode(roleOwner)
	h.sendText(500, "/start "+code)
	if s := h.sent(); len(s) != 3 || !strings.Contains(s[2], "Setting up WayHop") {
		t.Fatalf("said %q", s)
	}
	v := newHarness(t)
	v.be.conf = ConfigView{Known: true}
	code, _ = v.bot.gate.NewCode(roleViewer)
	v.sendText(501, "/start "+code)
	if s := v.sent(); len(s) != 2 {
		t.Fatalf("a viewer was offered the setup: %q", s)
	}
}

func TestUsingARoutersOwnTunnel(t *testing.T) {
	h, _ := configHarness(t)
	h.be.found = []FoundTunnel{{ID: "Wireguard1", Name: "Office", Kind: "wireguard"}}
	h.open(500, "add")
	h.tap(500, "Office")
	if c := h.lastChange(); c.Op != OpAdopt || c.ID != "Wireguard1" {
		t.Fatalf("change %+v", c)
	}
}

func TestWhyASiteDoesNotOpen(t *testing.T) {
	nl, direct := RouteTo{ID: "nl", Name: "NL"}, RouteTo{ID: "direct"}
	for _, tc := range []struct {
		name, want, button string
		r                  SiteReport
		change             Change
	}{
		{"provider", "does not open through the provider", "Send it through NL", SiteReport{Direct: ReachBlocked, Tunnel: ReachOK, Via: nl}, Change{Op: OpSite, ID: "example.com", Value: "nl"}},
		{"dns", "DNS gives no address", "Send it through NL", SiteReport{Direct: ReachNoName, Tunnel: ReachOK, Via: nl, Now: direct}, Change{Op: OpSite, ID: "example.com", Value: "nl"}},
		{"exit refused", "does not let in", "Send it past the VPN", SiteReport{Direct: ReachOK, Tunnel: ReachRefused, Via: nl, Now: nl}, Change{Op: OpSite, ID: "example.com", Value: "direct"}},
		{"exit down", "not working now", "Choose another way", SiteReport{Direct: ReachOK, Tunnel: ReachBlocked, Via: nl, Now: nl, ExitDown: true}, Change{}},
		{"blocked here", "A list here blocks it", "Choose another way", SiteReport{Direct: ReachOK, Tunnel: ReachOK, Via: nl, Now: RouteTo{ID: "block"}, List: "Ads"}, Change{}},
		{"site down", "The site itself", "", SiteReport{Direct: ReachBlocked, Tunnel: ReachBlocked, Via: nl}, Change{}},
		{"no such name", "no such name", "", SiteReport{Direct: ReachNoName, Tunnel: ReachNoName, Via: nl}, Change{}},
		{"opens", "From the router it opens", "", SiteReport{Direct: ReachOK, Tunnel: ReachOK, Via: nl}, Change{}},
		{"no tunnel", "no VPN connection to compare", "Add a connection", SiteReport{Direct: ReachBlocked, NoTunnel: true}, Change{}},
	} {
		h, _ := configHarness(t)
		h.be.report = tc.r
		h.sendText(500, "/fix https://example.com/page")
		text, _, _ := h.shown()
		if !strings.Contains(text, tc.want) || strings.Contains(text, "%!") || len(h.be.looked) != 1 || h.be.looked[0] != "example.com" {
			t.Errorf("%s: %v\n%s", tc.name, h.be.looked, text)
			continue
		}
		if tc.button == "" {
			if b, ok := h.find("🔧"); ok {
				t.Errorf("%s: a fix is offered where none helps: %+v", tc.name, b)
			}
			continue
		}
		h.tap(500, tc.button)
		if tc.change.Op == "" {
			continue
		}
		if c := h.lastChange(); c.Op != tc.change.Op || c.ID != tc.change.ID || c.Value != tc.change.Value {
			t.Errorf("%s: change %+v", tc.name, c)
		}
	}
	// A viewer gets the reason and no button that changes anything.
	h, _ := configHarness(t)
	h.st.t.Chats[0].Role = roleViewer
	h.be.report = SiteReport{Direct: ReachBlocked, Tunnel: ReachOK, Via: nl}
	h.sendText(500, "/fix example.com")
	if _, ok := h.find("🔧"); ok {
		t.Fatal("a viewer was offered the fix")
	}
}

func TestPlainWordsOpenThePage(t *testing.T) {
	for text, want := range map[string]string{
		"почему не открывается example.com": inDoctor, "why does example.com not open?": inDoctor, "чому не відкривається сайт": inDoctor,
		"добавь туннель": "add", "add a vpn file": "add", "додай підключення": "add",
		"настрой всё с нуля": "setup", "set up from scratch": "setup", "настройки": "menu", "settings": "menu",
		"поменяй dns": "dns", "мои списки": "lists:0", "подключения": "conns:0", "группы": "groups:0", "что изменилось": "changes:0",
		"скорость": inSpeed, "какие устройства в сети": inDevices, "hello there": "",
	} {
		if got := intentOf(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	h, _ := configHarness(t)
	h.sendText(500, "отправь example.com через vpn")
	h.tap(500, "NL")
	if c := h.lastChange(); c.Op != OpSite || c.ID != "example.com" || c.Value != "nl" {
		t.Fatalf("change %+v", c)
	}
}

func TestARefusedChangeSaysWhy(t *testing.T) {
	h, _ := configHarness(t)
	for err, want := range map[error]string{ErrStale: "changed meanwhile", ErrGone: "no longer there", ErrDenied: T("en", "err.denied"), errors.New("the name is taken"): "the name is taken"} {
		h.be.chErr = err
		h.open(500, "conn:"+h.bot.refs.ref("nl"))
		h.tap(500, "Switch off")
		if text, _, _ := h.shown(); !strings.Contains(text, want) {
			t.Fatalf("%v: %s", err, text)
		}
		if j := h.be.Journal(1); len(j) != 1 || j[0].Err == "" {
			t.Fatalf("a refused change is not in the journal: %+v", j)
		}
	}
	if text := h.open(500, "log:0"); !strings.Contains(text, "⚠️ Sam: connection switched off") {
		t.Fatalf("journal %s", text)
	}
}
