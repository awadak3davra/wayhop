package tgbot

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wayhop/internal/config"
)

var viewerGroup = config.TelegramChat{ID: -800, Name: "Family", Role: roleViewer, Lang: "en", Type: "group"}

const okMessage = `{"ok":true,"result":{"message_id":7,"chat":{"id":1,"type":"private"},"date":1}}`

const floodRefusal = `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 5","parameters":{"retry_after":5}}`

// One chat in Telegram's flood control does not hold back the alerts of the chats listed after it,
// nor the alerts queued behind this one. A member of a paired group can keep the group there by
// sending commands, and the round used to end at the group's refusal: the owner, listed later, got
// nothing. What can wait is held for the refused chat and reaches it as one summary afterwards.
func TestAChatInFloodControlDoesNotHoldBackTheOthers(t *testing.T) {
	h := newHarness(t, viewerGroup, owner)
	now := testNow
	h.bot.now = func() time.Time { return now }
	var flood atomic.Bool
	flood.Store(true)
	h.api.on("sendMessage", func(p map[string]any) (int, string) {
		if p["chat_id"] == float64(viewerGroup.ID) && flood.Load() {
			return 429, floodRefusal
		}
		return 200, okMessage
	})
	down, up := downUp()
	q := &queued{a: down, done: map[int64]bool{}}
	if err := h.bot.deliver(context.Background(), q); err != nil {
		t.Fatalf("deliver = %v, want the round finished: the group's alert is held, not waited for", err)
	}
	if o, g := len(h.sendsTo(owner.ID)), len(h.sendsTo(viewerGroup.ID)); o != 1 || g != 1 {
		t.Fatalf("the owner got %d messages (want 1), the group was tried %d times (want 1)", o, g)
	}
	// The next alert is not even offered to the chat Telegram is refusing.
	if err := h.bot.deliver(context.Background(), &queued{a: up, done: map[int64]bool{}}); err != nil {
		t.Fatal(err)
	}
	if o, g := len(h.sendsTo(owner.ID)), len(h.sendsTo(viewerGroup.ID)); o != 2 || g != 1 {
		t.Fatalf("second alert: the owner has %d messages (want 2), the group was tried %d times (want still 1)", o, g)
	}
	// While the refusal lasts no summary is tried either; after it the group gets one, with both.
	h.bot.flushHeld(context.Background())
	if g := len(h.sendsTo(viewerGroup.ID)); g != 1 {
		t.Fatalf("a summary was sent into flood control: %d calls", g)
	}
	flood.Store(false)
	now = now.Add(6 * time.Second)
	h.bot.flushHeld(context.Background())
	calls := h.sendsTo(viewerGroup.ID)
	if len(calls) != 2 {
		t.Fatalf("the group was called %d times after its flood control ended, want 2 (the refusal and one summary)", len(calls))
	}
	if text := calls[1].Params["text"].(string); !strings.Contains(text, "de-backup") {
		t.Errorf("the summary does not carry the held alerts: %q", text)
	}
}

// An alert that cannot wait (a critical one) is not held for a summary: the round goes on to the
// other chats, the refused chat is offered it once more, and then it is given up for that chat so
// it does not stay at the head of the queue.
func TestACriticalAlertIsOfferedTwiceToAChatInFloodControl(t *testing.T) {
	h := newHarness(t, viewerGroup, owner)
	h.api.on("sendMessage", func(p map[string]any) (int, string) {
		if p["chat_id"] == float64(viewerGroup.ID) {
			return 429, floodRefusal
		}
		return 200, okMessage
	})
	critical := simpleAlert(KindUplink, SevCritical, testNow, func(lang string) string { return T(lang, "al.uplink") })
	q := &queued{a: critical, done: map[int64]bool{}}
	err := h.bot.deliver(context.Background(), q)
	if err == nil || retryAfter(err) <= 0 {
		t.Fatalf("deliver = %v, want the group's refusal back so the alert is offered again", err)
	}
	if !q.done[owner.ID] || q.done[viewerGroup.ID] {
		t.Fatalf("done = %v, want the owner done and the group still owed", q.done)
	}
	if err := h.bot.deliver(context.Background(), q); err != nil {
		t.Fatalf("the second round still holds the alert: %v", err)
	}
	if o, g := len(h.sendsTo(owner.ID)), len(h.sendsTo(viewerGroup.ID)); o != 1 || g != floodRounds {
		t.Fatalf("the owner has %d messages (want 1), the group was tried %d times (want %d)", o, g, floodRounds)
	}
}

// Group chats cannot hold every handler slot. Each of a group's answers may wait in a slot, and the
// poll loop waits for a free one before it reads on: with all of them taken by one group, an owner's
// press was not read. A group's update that finds the groups' share taken is dropped, and a private
// chat's update is handled at once.
func TestGroupChatsLeaveASlotForPrivateChats(t *testing.T) {
	h := newHarness(t, viewerGroup, owner)
	release := make(chan struct{})
	var groupSends, ownerSends atomic.Int32
	h.api.on("sendMessage", func(p map[string]any) (int, string) {
		if p["chat_id"] == float64(viewerGroup.ID) {
			groupSends.Add(1)
			<-release
		} else {
			ownerSends.Add(1)
		}
		return 200, okMessage
	})
	groupUpdate := Update{Message: &Message{MessageID: 10, Chat: Chat{ID: viewerGroup.ID, Type: "group", Title: "Family"},
		Date: testNow.Unix(), Text: "/status", From: &User{ID: 4242, FirstName: "Kid"}}}
	ctx := context.Background()
	dispatched := make(chan struct{})
	go func() {
		defer close(dispatched)
		for i := 0; i < maxInflight+3; i++ {
			h.bot.dispatch(ctx, groupUpdate)
		}
		h.bot.dispatch(ctx, Update{Message: &Message{MessageID: 11, Chat: Chat{ID: owner.ID, Type: "private"},
			Date: testNow.Unix(), Text: "/status", From: &User{ID: owner.ID, FirstName: "Sam"}}})
	}()
	select {
	case <-dispatched:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("the poll loop waited behind a group's handlers")
	}
	deadline := time.Now().Add(10 * time.Second)
	for ownerSends.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if ownerSends.Load() != 1 {
		t.Errorf("the owner's command got %d answers while the group held its slots, want 1", ownerSends.Load())
	}
	close(release)
	h.bot.wg.Wait()
	if n := groupSends.Load(); n != maxInflight-1 {
		t.Errorf("%d of the group's %d commands were handled at once, want its share of %d", n, maxInflight+3, maxInflight-1)
	}
}

// A setting the bot stores is a rewrite of config.json on the router's flash, and in a group any
// member can press the buttons. Choosing the language a chat already has stores nothing, and a
// chat changes no more than prefSavesPerMinute settings a minute.
func TestSettingsPressesDoNotRewriteTheConfigWithoutEnd(t *testing.T) {
	h := newHarness(t, owner, viewerChat)
	now := testNow
	h.bot.now = func() time.Time { return now }

	for i := 0; i < 5; i++ {
		h.press(viewerChat.ID, cbLang+viewerChat.Lang)
	}
	if h.st.saves != 0 {
		t.Fatalf("choosing the current language stored the config %d times, want none", h.st.saves)
	}

	for i := 0; i < 20; i++ {
		lang := "en"
		if i%2 == 1 {
			lang = "ru"
		}
		h.press(viewerChat.ID, cbLang+lang)
		h.press(viewerChat.ID, cbAlertKind+KindExits)
	}
	if h.st.saves != prefSavesPerMinute {
		t.Fatalf("40 presses in one minute stored the config %d times, want %d", h.st.saves, prefSavesPerMinute)
	}
	// Another chat is not held to this one's count.
	h.press(owner.ID, cbLang+"ru")
	if h.st.saves != prefSavesPerMinute+1 {
		t.Errorf("the owner's change was refused because another chat used up its own allowance")
	}
	// A minute later the chat may change its settings again.
	now = now.Add(time.Minute + time.Second)
	before := h.st.saves
	h.press(viewerChat.ID, cbAlertKind+KindExits)
	if h.st.saves != before+1 {
		t.Errorf("a change a minute later was not stored")
	}
}

// An Apply the bot started is not cancelled by the bot's own stop. The bot is restarted when its
// token, API server or route is saved in the panel, and its context ended the Apply part-way.
func TestAnApplyOutlivesTheBotsStop(t *testing.T) {
	h := newHarness(t, owner)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the bot is stopping
	h.bot.applyTest(ctx, h.bot.chatView("en", owner), &Message{MessageID: 5, Chat: Chat{ID: owner.ID, Type: "private"}}, confirmation{arg: "r1"}, Actor{Chat: owner.ID, User: owner.ID, Name: "Sam"})
	h.be.mu.Lock()
	defer h.be.mu.Unlock()
	if len(h.be.applied) != 1 || h.be.applied[0] != "r1" {
		t.Fatalf("applied %v, want the Apply run", h.be.applied)
	}
	if h.be.applyCtxErr != nil {
		t.Errorf("the Apply was given a cancelled context: %v", h.be.applyCtxErr)
	}
}

// pressAs is a button press in chat by user.
func (h *harness) pressAs(chat, user int64, typ, data string) {
	h.bot.handle(context.Background(), Update{CallbackQuery: &CallbackQuery{
		ID: "q1", From: User{ID: user, FirstName: "Kid"}, Data: data,
		Message: &Message{MessageID: 99, Chat: Chat{ID: chat, Type: typ, Title: "Family"}},
	}})
	h.bot.wg.Wait()
}

// A group's settings are an owner's to change. The chat is what was paired, so every member
// reaches the buttons, and any of them could switch the group's alerts off or mute it for a week.
func TestAGroupsSettingsAreAnOwnersToChange(t *testing.T) {
	h := newHarness(t, owner, viewerGroup)
	const member = 4242
	h.pressAs(viewerGroup.ID, member, "group", cbAlertKind+KindExits)
	h.pressAs(viewerGroup.ID, member, "group", cbLang+"ru")
	h.pressAs(viewerGroup.ID, member, "group", cbMute+"10080")
	if h.st.saves != 0 {
		t.Fatalf("a member's presses stored the config %d times", h.st.saves)
	}
	if rec := h.chat(viewerGroup.ID); len(rec.AlertsOff) != 0 || rec.Lang != "en" {
		t.Fatalf("a member changed the group: %+v", rec)
	}
	if !h.bot.out.mutedUntil(viewerGroup.ID, testNow).IsZero() {
		t.Fatal("a member muted the group")
	}
	h.bot.handle(context.Background(), Update{Message: &Message{MessageID: 12, Chat: Chat{ID: viewerGroup.ID, Type: "group", Title: "Family"},
		Date: testNow.Unix(), Text: "/mute 600", From: &User{ID: member, FirstName: "Kid"}}})
	if !h.bot.out.mutedUntil(viewerGroup.ID, testNow).IsZero() {
		t.Fatal("a member muted the group with the command")
	}

	// The owner, in the same group, may.
	h.pressAs(viewerGroup.ID, owner.ID, "group", cbAlertKind+KindExits)
	if rec := h.chat(viewerGroup.ID); len(rec.AlertsOff) != 1 {
		t.Fatalf("the owner's press did not switch the group's alert: %+v", rec)
	}
	h.pressAs(viewerGroup.ID, owner.ID, "group", cbMute+"60")
	if h.bot.out.mutedUntil(viewerGroup.ID, testNow).IsZero() {
		t.Fatal("the owner could not mute the group")
	}

	// A private chat's person changes that chat's own settings, whatever their role.
	g := newHarness(t, owner, viewerChat)
	g.press(viewerChat.ID, cbAlertKind+KindExits)
	if rec := g.chat(viewerChat.ID); len(rec.AlertsOff) != 1 {
		t.Fatalf("a viewer could not switch their own alerts: %+v", rec)
	}

	// With no owner's private chat paired, the group keeps the old rule.
	o := newHarness(t, viewerGroup)
	o.pressAs(viewerGroup.ID, member, "group", cbAlertKind+KindExits)
	if rec := o.chat(viewerGroup.ID); len(rec.AlertsOff) != 1 {
		t.Fatalf("a group with no owner chat paired could not be changed at all: %+v", rec)
	}
}

// A Keep or Roll back press is handled even when the groups' share of the handlers is taken:
// Telegram does not send a press again, and the test Apply rolls back by itself when nobody answers.
// It comes from an owner's private chat. Any press from a group is dropped then, a decision too: no
// group may decide, not even one a config.json written by hand calls an owner.
func TestADecisionPressIsNeverDropped(t *testing.T) {
	ownerGroup := viewerGroup
	ownerGroup.ID, ownerGroup.Role = viewerGroup.ID-1, roleOwner
	h := newHarness(t, owner, viewerGroup, ownerGroup)
	for i := 0; i < cap(h.bot.groupSem); i++ {
		h.bot.groupSem <- struct{}{}
	}
	press := func(chat int64, data string) Update {
		return Update{CallbackQuery: &CallbackQuery{ID: "q9", From: User{ID: owner.ID, FirstName: "Sam"}, Data: data,
			Message: &Message{MessageID: 99, Chat: Chat{ID: chat, Type: "group", Title: "Family"}}}}
	}
	h.bot.dispatch(context.Background(), press(ownerGroup.ID, cbStatus))
	h.bot.dispatch(context.Background(), press(ownerGroup.ID, cbKeep+"w1"))
	h.bot.dispatch(context.Background(), press(viewerGroup.ID, cbKeep+"w1"))
	h.bot.dispatch(context.Background(), press(viewerGroup.ID, cbRollback+"w1"))
	h.bot.wg.Wait()
	if n := len(h.api.callsTo("answerCallbackQuery")); n != 0 {
		t.Fatalf("a press that decides nothing was handled with the groups' share taken (%d answers)", n)
	}
	h.bot.dispatch(context.Background(), press(owner.ID, cbKeep+"w1"))
	h.bot.wg.Wait()
	h.bot.actions.Wait()
	if n := len(h.api.callsTo("answerCallbackQuery")); n == 0 {
		t.Fatal("a Keep press was dropped with the groups' share taken")
	}
}

// An alert that is given up for a chat in flood control is not lost and leaves nothing open: it
// joins the chat's summary, and the incident it closes is closed for that chat. Left open, the
// incident's message was the one the next alert about it edited.
func TestAnAlertGivenUpClosesItsIncidentAndIsHeld(t *testing.T) {
	h := newHarness(t, viewerGroup, owner)
	h.api.on("sendMessage", func(p map[string]any) (int, string) {
		if p["chat_id"] == float64(viewerGroup.ID) {
			return 429, floodRefusal
		}
		return 200, okMessage
	})
	down, up := downUp()
	incs := down.incidents()
	if len(incs) == 0 || !up.Resolves {
		t.Fatalf("fixture: incidents %v, resolves %v", incs, up.Resolves)
	}
	for _, inc := range incs {
		h.bot.out.setOpen(viewerGroup.ID, inc, 77)
	}
	q := &queued{a: up, done: map[int64]bool{}}
	for round := 0; round < floodRounds; round++ {
		_ = h.bot.deliver(context.Background(), q)
	}
	if !q.done[viewerGroup.ID] {
		t.Fatal("the alert still holds the queue for the refused chat")
	}
	for _, inc := range incs {
		if _, open := h.bot.out.openMsg(viewerGroup.ID, inc); open {
			t.Errorf("incident %q is still open for the chat the all-clear was given up for", inc)
		}
	}
	held := false
	for _, c := range h.bot.out.heldChats() {
		held = held || c == viewerGroup.ID
	}
	if !held {
		t.Error("the alert that was given up is not in the chat's summary")
	}
}
