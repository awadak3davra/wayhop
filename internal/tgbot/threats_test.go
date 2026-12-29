package tgbot

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
)

// One test for each row of the threat table in docs/TELEGRAM_BOT.md (development repository) that the bot itself
// answers for.
// The daemon's half is in internal/server/tgconfig_test.go.

// everyConfigButton is data for each kind of settings button, as somebody who read the source would
// forge it.
var forged = []string{cbPage + "menu", cbPage + "conns:0", cbPage + "log:0", cbPage + "add", cbPage + "setup", cbAct + "aaaaaaaaaaaaaaaa", cbAct, cbKey + "aaaa:1", cbPage, cbPage + "own:x:-1", cbPage + "via:::"}

func TestThreatStranger(t *testing.T) {
	h, _ := configHarness(t)
	for _, data := range forged {
		h.pressOn(777, 777, 99, data)
	}
	h.sendText(777, "/settings")
	h.sendText(777, "/add vless://"+secretUUID+"@de.example.net:443")
	if len(h.edited()) != 0 || len(h.be.made)+len(h.be.read) != 0 {
		t.Fatalf("a stranger got through: %q", h.edited())
	}
	for _, s := range h.sent() {
		if strings.Contains(s, "NL") || strings.Contains(s, "example.net") {
			t.Fatalf("a stranger was told about the router: %q", s)
		}
	}
}

func TestThreatViewerAndGroup(t *testing.T) {
	h, _ := configHarness(t)
	handEdited := config.TelegramChat{ID: -900, Name: "Family", Role: roleOwner, Lang: "en", Type: "group"}
	h.st.t.Chats = append(h.st.t.Chats, viewerChat, viewerGroup, handEdited)
	// A real button of the owner, pressed from elsewhere.
	h.open(500, "conn:"+h.bot.refs.ref("nl"))
	off := h.button("Switch off").CallbackData
	for _, data := range append([]string{off}, forged...) {
		h.pressOn(viewerChat.ID, viewerChat.ID, 99, data)
		for _, chat := range []int64{viewerGroup.ID, handEdited.ID} {
			h.pressAs(chat, owner.ID, "group", data) // even the owner, in a group
			h.pressAs(chat, 4242, "group", data)
		}
	}
	if len(h.be.made) != 0 {
		t.Fatalf("changed %+v", h.be.made)
	}
	for _, c := range h.api.callsTo("editMessageText") {
		if id := c.Params["chat_id"]; id != float64(500) {
			t.Fatalf("a settings page was shown in chat %v", id)
		}
	}
	// The button is still the owner's own.
	h.pressOn(500, 500, 99, off)
	if len(h.be.made) != 1 {
		t.Fatal("the owner's button was spent by somebody else")
	}
}

// A button works for one press, in one message, for one person, and not for ever.
func TestThreatRepeatedForwardedOrOldButton(t *testing.T) {
	h, _ := configHarness(t)
	now := testNow
	h.bot.now = func() time.Time { return now }
	h.st.t.Chats = append(h.st.t.Chats, config2Owner)
	page := "conn:" + h.bot.refs.ref("nl")
	h.open(500, page)
	off := h.button("Switch off").CallbackData
	h.pressOn(500, 500, 98, off) // in another message
	h.pressOn(501, 501, 99, off) // in another owner's chat
	h.pressOn(500, 501, 99, off) // another person in that chat
	if len(h.be.made) != 0 {
		t.Fatalf("changed %+v", h.be.made)
	}
	h.pressOn(500, 500, 99, off)
	h.pressOn(500, 500, 99, off)
	if len(h.be.made) != 1 {
		t.Fatalf("one button made %d changes", len(h.be.made))
	}
	h.open(500, page)
	off = h.button("Switch off").CallbackData
	h.open(500, page) // the message was drawn again: the buttons it had are gone
	h.pressOn(500, 500, 99, off)
	h.open(500, page)
	off = h.button("Switch off").CallbackData
	now = now.Add(actTTL + time.Second)
	h.pressOn(500, 500, 99, off)
	if len(h.be.made) != 1 || !strings.Contains(h.lastAnswer(), "expired") {
		t.Fatalf("an old button ran: %d changes, answer %q", len(h.be.made), h.lastAnswer())
	}
}

// A yes and its Cancel decide one question: either ends both, and the yes runs out in two minutes.
func TestThreatOldQuestion(t *testing.T) {
	h, _ := configHarness(t)
	now := testNow
	h.bot.now = func() time.Time { return now }
	h.open(500, "conn:"+h.bot.refs.ref("nl"))
	h.tap(500, "Delete")
	yes := h.button("Yes").CallbackData
	now = now.Add(actAskTTL + time.Second)
	h.pressOn(500, 500, 99, yes)
	h.open(500, "conn:"+h.bot.refs.ref("nl"))
	h.tap(500, "Delete")
	yes = h.button("Yes").CallbackData
	h.tap(500, "Cancel")
	h.pressOn(500, 500, 99, yes)
	if len(h.be.made) != 0 {
		t.Fatalf("changed %+v", h.be.made)
	}
}

func TestThreatStolenPhone(t *testing.T) {
	h, log := configHarness(t)
	now := testNow
	h.bot.now = func() time.Time { return now }
	h.st.t.Chats = append(h.st.t.Chats, config2Owner)
	h.be.pin = "4711"
	page := "conn:" + h.bot.refs.ref("nl")
	// Every change waits for the PIN.
	h.open(500, page)
	h.tap(500, "Switch off")
	if len(h.be.made) != 0 {
		t.Fatal("changed without the PIN")
	}
	h.typePIN(500, "4711")
	if len(h.be.made) != 1 {
		t.Fatal("the right PIN did not run the change")
	}
	// What can be taken back does not ask again for a while; what cannot always does.
	h.open(500, page)
	h.tap(500, "Switch off")
	if len(h.be.made) != 2 {
		t.Fatal("asked again within ten minutes")
	}
	h.open(500, page)
	h.tap(500, "Delete")
	h.tap(500, "Yes")
	if len(h.be.made) != 2 {
		t.Fatal("deleted without asking for the PIN again")
	}
	h.tap(500, "Cancel")
	now = now.Add(pinOpenFor + time.Second)
	h.open(500, page)
	h.tap(500, "Switch off")
	if len(h.be.made) != 2 {
		t.Fatal("the PIN stayed open too long")
	}
	// Five wrong ones close the chat for an hour, and the other owner hears of it.
	for i := 0; i < pinTries; i++ {
		h.typePIN(500, "1234")
	}
	if text, _, _ := h.shown(); !strings.Contains(text, "Too many wrong PINs") {
		t.Fatalf("got %s", text)
	}
	h.drain()
	if s := h.sendsTo(config2Owner.ID); len(s) == 0 || !strings.Contains(string(s[len(s)-1].Raw), "Five wrong PINs") {
		t.Fatalf("the other owner was not told: %v", s)
	}
	h.open(500, page)
	h.tap(500, "Switch off")
	if text, _, _ := h.shown(); !strings.Contains(text, "Too many wrong PINs") || len(h.be.made) != 2 {
		t.Fatalf("a locked chat went on: %s", text)
	}
	now = now.Add(pinWindow + time.Second)
	h.open(500, page)
	h.tap(500, "Switch off")
	h.typePIN(500, "4711")
	if len(h.be.made) != 3 {
		t.Fatal("the lock did not end")
	}
	// The PIN is nowhere in what was sent or logged.
	if strings.Contains(h.said(), "4711") || strings.Contains(log.String(), "4711") {
		t.Fatal("the PIN was written out")
	}
}

// The PIN is asked for by the maintenance that changes the router, and not by Keep.
func TestPINForMaintenance(t *testing.T) {
	h, _ := configHarness(t)
	h.be.pin = "4711"
	h.press(500, cbAsk+actRestart)
	h.tap(500, "Restart")
	if h.be.restarts != 0 {
		t.Fatal("restarted without the PIN")
	}
	h.typePIN(500, "4711")
	if h.be.restarts != 1 {
		t.Fatal("the right PIN did not restart")
	}
	h.bot.now = func() time.Time { return testNow.Add(pinOpenFor + time.Minute) }
	for i, a := range []string{actLists, actSub} {
		h.bot.pins.wrong(500) // as if ten minutes went by
		h.press(500, cbDo+a)
		if h.be.refreshed != i {
			t.Fatalf("%s without the PIN", a)
		}
		h.typePIN(500, "4711")
		if h.be.refreshed != i+1 {
			t.Fatalf("%s did not run after the PIN", a)
		}
	}
	if j := h.be.Journal(2); len(j) != 2 || j[0].Op != actSub || j[1].Op != actLists {
		t.Fatalf("the refreshes are not in the journal: %+v", j)
	}
}

// Keypads sent off together are as many tries: the check is slow, the count is not after it.
func TestPINTriesAreCountedBeforeTheCheck(t *testing.T) {
	var p pins
	for i := 0; i < pinTries; i++ {
		if left, ok := p.try(500, testNow); !ok || left != pinTries-1-i {
			t.Fatalf("try %d: %d left, %v", i+1, left, ok)
		}
	}
	if _, ok := p.try(500, testNow); ok {
		t.Fatal("one try too many")
	}
	p.right(500, testNow)
	if _, ok := p.try(500, testNow); !ok {
		t.Fatal("the right PIN did not give the tries back")
	}
}

// The digits count in the order they were pressed, whichever worker gets to them first.
func TestDigitsKeepTheirOrder(t *testing.T) {
	h, _ := configHarness(t)
	h.be.pin = "123456789012"
	h.open(500, "conn:"+h.bot.refs.ref("nl"))
	h.tap(500, "Switch off")
	_, _, msg := h.shown()
	press := func(label string) {
		h.bot.dispatch(context.Background(), Update{CallbackQuery: &CallbackQuery{ID: "q", From: User{ID: 500}, Data: h.button(label).CallbackData,
			Message: &Message{MessageID: msg, Chat: Chat{ID: 500, Type: "private"}}}})
	}
	for _, d := range h.be.pin {
		press(string(d))
	}
	press("✅")
	h.settle()
	if len(h.be.pins) != 1 || h.be.pins[0] != h.be.pin || len(h.be.made) != 1 {
		t.Fatalf("typed %q", h.be.pins)
	}
	// Digits from another message or person are not taken.
	h.bot.pins = pins{}
	h.open(500, "conn:"+h.bot.refs.ref("nl"))
	h.tap(500, "Switch off")
	one := h.button("1").CallbackData
	h.pressOn(500, 500, msg+1, one)
	h.pressOn(500, 777, msg, one)
	if n, _ := h.bot.pins.typed(strings.Split(one, ":")[1], &CallbackQuery{From: User{ID: 500}, Message: &Message{MessageID: msg, Chat: Chat{ID: 500}}}, testNow); n != 0 {
		t.Fatalf("%d digits came from elsewhere", n)
	}
}

func TestThreatTokenInOtherHands(t *testing.T) {
	h, _ := configHarness(t)
	now := testNow
	h.bot.now = func() time.Time { return now }
	h.be.pin = "4711"
	h.bot.noteConflict() // this router's own last poll, after a restart
	h.sendFile(500, "a.conf", []byte(confFile))
	if len(h.be.read) != 1 {
		t.Fatal("one refusal stopped the files")
	}
	for i := 0; i < 4; i++ {
		now = now.Add(time.Minute)
		h.bot.noteConflict()
	}
	h.drain()
	warned := 0
	for _, s := range h.sent() {
		if strings.Contains(s, "Somebody else is reading") {
			warned++
		}
	}
	if warned != 1 {
		t.Fatalf("warned %d times", warned)
	}
	h.sendFile(500, "a.conf", []byte(confFile))
	h.press(500, cbAsk+actBackup)
	if text, _, _ := h.shown(); len(h.be.read) != 1 || !strings.Contains(text, "another program") {
		t.Fatalf("keys still travel: %s", text)
	}
	if len(h.api.callsTo("deleteMessage")) != 2 {
		t.Fatal("the file that was not read stays in the chat")
	}
	now = now.Add(sharedForget + time.Minute)
	h.sendFile(500, "a.conf", []byte(confFile))
	if len(h.be.read) != 2 {
		t.Fatal("files stay refused after the other program left")
	}
}

// With a Bot API server reached in the clear a press may be forged on the way: nothing can be changed.
func TestThreatServerInTheClear(t *testing.T) {
	h, _ := configHarness(t)
	h.open(500, "conn:"+h.bot.refs.ref("nl"))
	off := h.button("Switch off").CallbackData
	h.be.access.Untrusted = true
	h.pressOn(500, 500, 99, off)
	h.sendFile(500, "a.conf", []byte(confFile))
	h.sendText(500, "/settings")
	for _, a := range []string{actRestart, actApply, actBackup, actRoutingOff, actInstall} {
		h.press(500, cbAsk+a)
	}
	h.press(500, cbDo+actLists)
	h.press(500, cbDo+actSub)
	// The alerts are what would tell the owner about a forged press: they stay on.
	h.press(500, cbMute+"24")
	h.press(500, cbAlertKind+KindExits)
	h.sendText(500, "/mute 24")
	if c := h.st.t.Chats[0]; len(c.AlertsOff) != 0 || !h.bot.out.mutedUntil(500, testNow).IsZero() {
		t.Fatalf("the alerts were switched off: %+v", c)
	}
	if h.be.refreshed != 0 {
		t.Fatal("something was downloaded over an open connection")
	}
	if len(h.be.made)+len(h.be.read)+h.be.restarts+h.be.backups != 0 || len(h.api.callsTo("getFile")) != 0 {
		t.Fatal("something was done over an open connection")
	}
	// A question asked before the server was changed is not answered either.
	h.be.access.Untrusted = false
	h.press(500, cbAsk+actRestart)
	yes := h.button("Restart")
	h.be.access.Untrusted = true
	h.pressOn(500, 500, 99, yes.CallbackData)
	if h.be.restarts != 0 {
		t.Fatal("restarted over an open connection")
	}
}

func TestThePanelCanLimitTheChats(t *testing.T) {
	h, _ := configHarness(t)
	h.be.access.Basic = true
	h.sendText(500, "/settings")
	if text, _, _ := h.shown(); !strings.Contains(text, "switched off in the panel") {
		t.Fatalf("got %s", text)
	}
	h.press(500, cbMore)
	if _, ok := h.find("Set up"); ok {
		t.Fatal("the settings are still in the menu")
	}
	h.press(500, cbAsk+actRestart)
	h.tap(500, "Restart")
	if h.be.restarts != 1 {
		t.Fatal("maintenance is gone too")
	}
}

// Taking protection away is asked about again, needs the PIN each time, and the other owners hear.
func TestThreatProtectionTakenAway(t *testing.T) {
	h, _ := configHarness(t)
	h.st.t.Chats = append(h.st.t.Chats, config2Owner)
	h.be.pin, h.be.weakens = "4711", map[Op]bool{OpGroupKill: true}
	h.open(500, "group:"+h.bot.refs.ref("grp"))
	h.tap(500, "Switch the kill switch off")
	h.typePIN(500, "4711")
	text, _, _ := h.shown()
	if len(h.be.made) != 0 || !strings.Contains(text, "takes protection away") || !strings.Contains(text, "«Fast»") {
		t.Fatalf("made %+v, shown %s", h.be.made, text)
	}
	h.tap(500, "Yes")
	if len(h.be.made) != 0 {
		t.Fatal("the PIN typed for the first question answered the second")
	}
	h.typePIN(500, "4711")
	if c := h.lastChange(); c.Op != OpGroupKill || !c.Strong || c.Value != "off" {
		t.Fatalf("change %+v", c)
	}
	h.drain()
	s := h.sendsTo(config2Owner.ID)
	if len(s) != 1 || !strings.Contains(string(s[0].Raw), "Protection was reduced") {
		t.Fatalf("the other owner was not told: %v", s)
	}
}

// Everything a chat did is in the journal, with who did it, and the journal names no key.
func TestJournalOfActions(t *testing.T) {
	h, log := configHarness(t)
	h.be.pin = "4711"
	h.sendFile(500, "travel.conf", []byte(confFile))
	h.tap(500, "✅ Add")
	h.typePIN(500, "1111")
	h.typePIN(500, "4711")
	h.open(500, "conn:"+h.bot.refs.ref("nl"))
	h.tap(500, "Switch off")
	h.press(500, cbAsk+actRestart)
	h.tap(500, "Restart")
	var ops []string
	for _, e := range h.be.Journal(20) {
		if e.Who != "Sam" || e.Chat != 500 || e.At.IsZero() {
			t.Fatalf("entry %+v", e)
		}
		ops = append(ops, e.Op)
	}
	if got := strings.Join(ops, " "); got != "restart conn.off import pin.wrong" {
		t.Fatalf("journal %q", got)
	}
	h.noSecret(log)
	h.open(500, "log:0")
	h.noSecret(log)
}

// What the daemon returns to the bot has no place for a secret, whatever is put into it later.
func TestNoPlaceForASecret(t *testing.T) {
	for _, name := range fieldNames(ConfigView{}, ImportPreview{}, ReplacePreview{}, ImportResult{}, PendingChange{}, SiteReport{}, Component{}, FoundTunnel{}, JournalEntry{}, Access{}) {
		low := strings.ToLower(name)
		for _, bad := range []string{"key", "password", "secret", "token", "uuid", "url", "psk", "hash"} {
			if strings.Contains(low, bad) && name != "ReplacePreview.NewKeys" {
				t.Errorf("%s looks like a place for a secret", name)
			}
		}
	}
}

// Over such a server nobody becomes an owner either, and a running test is left to the fail-safe.
func TestThreatServerInTheClearDecidesNothing(t *testing.T) {
	h, _ := configHarness(t)
	h.be.pulse.FailSafe = FailSafePulse{Pending: true, Live: true, Phase: "armed", Window: "w1", SecondsLeft: 90}
	h.be.access.Untrusted = true
	h.press(500, cbKeep+"w1")
	h.press(500, cbRollback+"w1")
	h.settle()
	if h.be.kept+h.be.rolledBack != 0 {
		t.Fatal("a press that may be forged decided a test")
	}
	if a := h.lastAnswer(); !strings.Contains(a, "without encryption") {
		t.Fatalf("answered %q", a)
	}
	for _, role := range []string{roleOwner, roleViewer} {
		code, _ := h.bot.gate.NewCode(role)
		h.text(900, "private", "/start "+code, "en")
		got := ""
		for _, c := range h.chats() {
			if c.ID == 900 {
				got = c.Role
			}
		}
		if role == roleOwner && got != "" || role == roleViewer && got != roleViewer {
			t.Fatalf("%s: paired as %q", role, got)
		}
	}
}

// A person's chat never moves to another id and never is a channel, whatever a message claims.
func TestThreatForgedMoveOfAPersonsChat(t *testing.T) {
	h, _ := configHarness(t)
	h.bot.handle(context.Background(), Update{Message: &Message{MessageID: 3, Chat: Chat{ID: 500, Type: "private"}, Date: testNow.Unix(), MigrateToChatID: 666}})
	h.bot.handle(context.Background(), Update{Message: &Message{MessageID: 4, Chat: Chat{ID: 666, Type: "private"}, Date: testNow.Unix(), MigrateFromChatID: 500}})
	h.bot.handle(context.Background(), Update{Message: &Message{MessageID: 5, Chat: Chat{ID: 500, Type: "channel"}, Date: testNow.Unix(), Text: "/status"}})
	if c := h.chats(); len(c) != 1 || c[0].ID != 500 || c[0].Role != roleOwner || c[0].Type == "channel" {
		t.Fatalf("%+v", c)
	}
}

// When Telegram refuses to edit the message the keypad was to be in, the keypad in the new one works.
func TestTheKeypadWorksInAMessageSentAnew(t *testing.T) {
	h, _ := configHarness(t)
	h.be.pin = "4711"
	h.press(500, cbAsk+actBackup)
	yes := h.button("Send the backup")
	h.api.on("editMessageText", func(map[string]any) (int, string) {
		return http.StatusBadRequest, `{"ok":false,"error_code":400,"description":"Bad Request: message can't be edited"}`
	})
	h.pressOn(500, 500, 99, yes.CallbackData)
	h.settle()
	h.typePIN(500, "4711")
	if h.be.backups != 1 {
		t.Fatalf("the PIN was not taken: %s", h.lastAnswer())
	}
}

// A backup that may stay in the chat is named: Telegram's answer was lost, or the time to delete it was not stored.
func TestABackupThatMayStayIsNamed(t *testing.T) {
	for name, want := range map[string]string{"lost": "If the file did arrive", "unsaved": "I will not be able to delete", "refused": "could not be sent"} {
		h, _ := configHarness(t)
		h.be.pin = "4711"
		h.press(500, cbAsk+actBackup)
		h.tap(500, "Send the backup")
		h.api.on("sendDocument", func(map[string]any) (int, string) {
			switch name {
			case "lost":
				return http.StatusOK, "{" // the connection broke in the middle of the answer
			case "refused":
				return http.StatusBadRequest, `{"ok":false,"error_code":400,"description":"Bad Request: not enough rights"}`
			}
			h.st.mu.Lock()
			h.st.full = true
			h.st.mu.Unlock()
			return http.StatusOK, `{"ok":true,"result":{"message_id":77,"chat":{"id":500,"type":"private"},"date":1}}`
		})
		h.typePIN(500, "4711")
		text := lastEdit(h)
		if !strings.Contains(text, want) || name == "refused" && strings.Contains(text, "did arrive") {
			t.Errorf("%s: %q", name, text)
		}
	}
}

// Links people wrap in words, quotes and brackets are keys too.
func TestAKeyIsSeenInsideAMessage(t *testing.T) {
	for text, want := range map[string]bool{
		"Key:vless://a@b.example:1": true, "«vless://a@b.example:1»": true, "(ss://abc)": true, "`trojan://x@y.example`": true,
		"see https://example.com/a": false, "foo.vless//x": false, "tg://resolve?domain=x": false,
	} {
		if got := holdsConfig(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
	for text, want := range map[string]string{
		"Here is my subscription https://prov.example/sub/a1b2c3d4e5f6a7b8c9d0, enjoy":  "https://prov.example/sub/a1b2c3d4e5f6a7b8c9d0",
		"подписка:https://prov.example/s?token=Zz9_aaaaaaaaaaaaaaaa":                    "https://prov.example/s?token=Zz9_aaaaaaaaaaaaaaaa",
		"why does https://news.example/2026/12/a-long-title-of-an-article not open":     "",
		"https://a.example/a1b2c3d4e5f6a7b8c9d0 https://b.example/a1b2c3d4e5f6a7b8c9d0": "",
	} {
		got := ""
		if u := subscriptionIn(text); u != nil {
			got = u.String()
		}
		if got != want {
			t.Errorf("%q: %q", text, got)
		}
	}
	h, _ := configHarness(t)
	h.sendText(500, "Here is my subscription https://prov.example/sub/a1b2c3d4e5f6a7b8c9d0")
	h.tap(500, "subscription")
	if len(h.be.read) != 1 || h.be.read[0].URL != "https://prov.example/sub/a1b2c3d4e5f6a7b8c9d0" || len(h.api.callsTo("deleteMessage")) != 1 {
		t.Fatalf("read %+v", h.be.read)
	}
}
