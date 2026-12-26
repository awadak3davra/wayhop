package tgbot

import (
	"context"
	"strings"
	"testing"

	"wayhop/internal/config"
)

// Whoever pairs a chat with the bot is named to the owners there already: a chat paired quietly by
// somebody who had the panel for a minute kept its access after the password was changed.
func TestOwnersHearOfANewChat(t *testing.T) {
	h := newHarness(t, owner, viewerChat)
	code, _ := h.bot.gate.NewCode(roleOwner)
	h.text(901, "private", "/start "+code, "en")
	before := len(h.sendsTo(901))
	q := h.bot.out.peek()
	if q == nil {
		t.Fatal("nothing was queued for the owners")
	}
	if err := h.bot.deliver(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	got := h.sendsTo(owner.ID)
	if len(got) != 1 || !strings.Contains(got[0].Params["text"].(string), "<b>Sam</b> can now use this bot, role: <b>owner</b>") {
		t.Fatalf("the owner got %+v", got)
	}
	if n := len(h.sendsTo(viewerChat.ID)) + len(h.sendsTo(901)) - before; n != 0 {
		t.Errorf("%d messages to a viewer and to the new chat itself", n)
	}
	// A new owner is news at any hour; it is never switched off with the alert kinds.
	if a := accessAlert(config.TelegramChat{ID: 5, Role: roleOwner}, testNow); a.Sev != SevCritical || !a.goesTo(config.Telegram{AlertsOff: AlertKinds}, owner) {
		t.Errorf("severity %v", a.Sev)
	}
}

// A code made before the panel's password was changed does not work after it.
func TestRevokedCodesDoNotPair(t *testing.T) {
	g := NewGate()
	code, _ := g.NewCode(roleOwner)
	g.RevokeCodes()
	if _, res := g.Redeem(Chat{ID: 1, Type: "private"}, code); res != RedeemBad {
		t.Fatalf("a revoked code: %v", res)
	}
}

// The Apply question acknowledges the findings it named, and the router refuses one it did not.
func TestApplyAcknowledgesWhatWasShown(t *testing.T) {
	ru := owner
	ru.Lang = "ru"
	h := newHarness(t, ru)
	h.be.preview = ApplyPreview{Pending: true, Rev: "r1", Confirms: []string{"Connection cannot authenticate"}, Acks: []string{"endpoint.auth:a"}}
	h.press(500, cbAsk+actApply)
	if q := lastEdit(h); !strings.Contains(q, "• Подключение не может войти") {
		t.Errorf("the finding is not in the chat's language: %q", q)
	}
	h.be.preview.Acks = append(h.be.preview.Acks, "endpoint.auth:b") // found after the question
	h.be.applyErr = ErrReviewChanged
	h.press(500, h.buttonData("editMessageText", "Применить как тест"))
	if len(h.be.applied) != 1 || h.be.applied[0] != "r1 endpoint.auth:a" {
		t.Fatalf("applied %q", h.be.applied)
	}
	if e := lastEdit(h); !strings.Contains(e, "поэтому ничего не применено") {
		t.Errorf("got %q", e)
	}
	v := h.bot.chatView("ru", ru)
	if s := errorText(v, &DaemonError{Message: "Connection cannot authenticate", Remedy: "Try again."}); s != "Подключение не может войти. Try again." {
		t.Errorf("a refusal of the router: %q", s)
	}
}

// Before the first Apply nothing of WayHop's carries traffic: the bot said "All good" where the panel
// says it is not set up. A core that runs, or an exit that answers, is judged as before.
func TestVerdictBeforeTheFirstApply(t *testing.T) {
	never := Changes{Known: true, Pending: true, Never: true}
	for _, tc := range []struct {
		name string
		s    Status
		want Health
	}{
		{"nothing applied", Status{Changes: never}, HealthNotSetUp},
		{"installed core that has nothing to run", Status{Changes: never, Core: Core{Available: true}}, HealthNotSetUp},
		{"a core that runs", Status{Changes: never, Core: Core{Available: true, Running: true}}, HealthGood},
		{"the first Test Apply", Status{Changes: never, FailSafe: FailSafe{Armed: true}}, HealthTesting},
		{"applied once, core stopped", Status{Changes: Changes{Known: true}, Core: Core{Available: true}}, HealthDown},
	} {
		if got := tc.s.Verdict(); got != tc.want {
			t.Errorf("%s: verdict %v, want %v", tc.name, got, tc.want)
		}
	}
	h := newHarness(t, owner)
	h.be.status = Status{Changes: never}
	h.text(500, "private", "/status", "en")
	if got := h.sent(); len(got) != 1 || !strings.HasPrefix(got[0], "⚪ <b>Not set up yet") {
		t.Fatalf("got %q", got)
	}
}
