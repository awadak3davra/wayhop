package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/platform"
	"wayhop/internal/tgbot"
	"wayhop/web"
)

// Letting a chat in from the panel, or giving it a role with more in it, is told to the owners; taking
// a role away is not.
func TestPanelAccessChangesAreToldToTheOwners(t *testing.T) {
	s := tgServer(t)
	said := make(chan string, 64)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			var m struct {
				ChatID int64  `json:"chat_id"`
				Text   string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&m)
			if m.ChatID == 500 {
				said <- m.Text
			}
			_, _ = io.WriteString(w, `{"ok":true,"result":{"message_id":1,"chat":{"id":500,"type":"private"},"date":1}}`)
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			select {
			case <-r.Context().Done():
			case <-time.After(200 * time.Millisecond):
			}
			_, _ = io.WriteString(w, `{"ok":true,"result":[]}`)
		case strings.HasSuffix(r.URL.Path, "/getMe"):
			_, _ = io.WriteString(w, `{"ok":true,"result":{"id":7,"is_bot":true,"first_name":"Bot","username":"some_bot"}}`)
		default:
			_, _ = io.WriteString(w, `{"ok":true,"result":true}`)
		}
	}))
	defer api.Close()
	if err := s.UpdateTelegram(func(tg *config.Telegram) error {
		*tg = config.Telegram{Enabled: true, Token: tgTestToken, APIBase: api.URL, Chats: []config.TelegramChat{
			{ID: 500, Name: "Me", Role: config.TelegramOwner, Lang: "en"}, {ID: 600, Name: "Kid", Role: config.TelegramOwner, Lang: "en"}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); s.telegram().Reload() }()
	s.telegram().Start(ctx)
	next := func(want string) {
		t.Helper()
		for {
			select {
			case text := <-said:
				if strings.Contains(text, "can now use this bot") {
					if !strings.Contains(text, want) {
						t.Fatalf("the owner was told %q, want %q", text, want)
					}
					return
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("the owner was not told: %s", want)
			}
		}
	}
	s.telegram().Gate().Seen(tgbot.Chat{ID: 777, Type: "private"}, &tgbot.User{ID: 777, FirstName: "Guest"})
	tgDo(t, s, http.MethodPost, "/api/telegram/strangers/777/allow", `{}`)
	next("<b>Guest</b> can now use this bot, role: <b>viewer</b>")
	tgDo(t, s, http.MethodPut, "/api/telegram/chats/600", `{"role":"alerts"}`) // less than it had: no news
	tgDo(t, s, http.MethodPut, "/api/telegram/chats/777", `{"role":"owner"}`)
	next("<b>Guest</b> can now use this bot, role: <b>owner</b>")
}

// A pairing code made before the password was changed, or before everybody else was signed out, pairs
// nobody after it.
func TestPairingCodesEndWithTheSessions(t *testing.T) {
	server, handler, _ := authTestServer(t)
	session, csrf := setupAuth(t, handler, false, nil)
	for i, call := range []struct{ path, body string }{
		{"/api/auth/signout-others", `{}`},
		{"/api/auth/password", `{"current_password":"` + authTestPassword + `","new_password":"` + authNewPassword + `"}`},
	} {
		code, _ := server.telegram().Gate().NewCode(config.TelegramOwner)
		w := authRequest(t, handler, http.MethodPost, call.path, call.body, session, csrf, false)
		if w.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", call.path, w.Code, w.Body)
		}
		if role, res := server.telegram().Gate().Redeem(tgbot.Chat{ID: int64(i + 1), Type: "private"}, code); res == tgbot.RedeemOK {
			t.Errorf("%s: a code made before it still pairs a chat as %s", call.path, role)
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == authSessionCookie && c.Value != "" {
				session = c
			}
		}
		if next, _ := authResponse(t, w)["csrf_token"].(string); next != "" {
			csrf = next
		}
	}
}

// The bot says a finding in the panel's own words for it.
func TestPanelWords(t *testing.T) {
	fsys := fstest.MapFS{
		"i18n/ru/review.js": {Data: []byte(`x["ru"], {"Say \"Go\"": "нет", "Go": "Вперёд", "A <b> & c": "А <b> и в", "Many|Few": ["x"]});`)},
		"i18n/ru.js":        {Data: []byte(`window.WR_DICTS["ru"] = {"Later": "Потом\nещё"};`)},
	}
	for in, want := range map[string]string{"Go": "Вперёд", "A <b> & c": "А <b> и в", "Later": "Потом\nещё", "Many|Few": "Many|Few", "None": "None", "": ""} {
		if got := panelWords(fsys, "ru", in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
	if got := panelWords(fsys, "uk", "Go"); got != "Go" {
		t.Errorf("a language without a file: %q", got)
	}
	// The real dictionary: a finding the bot shows before an Apply, in both languages it speaks.
	_, title, _, _ := findingTemplate(PlanFinding{ID: "endpoint.external.missing"})
	for _, lang := range []string{"ru", "uk"} {
		if got := panelWords(web.FS(), lang, title); got == title {
			t.Errorf("%s: %q has no translation in the panel's files", lang, title)
		}
	}
}

// The bot's Apply acknowledges the findings its question named. One found since then is asked about,
// not acknowledged in the owner's name.
func TestBotApplyAcknowledgesOnlyWhatItShowed(t *testing.T) {
	s, fake := applytest_server(t)
	s.caps.set = applytest_caps([]string{platform.CapEngineAmneziaWG})
	if err := s.store.UpsertEndpoint(opshandlers_awgEndpoint("awgA")); err != nil {
		t.Fatal(err)
	}
	b, missing := tgBackend{s}, false
	s.binaryPresentOf = func(string) bool { return !missing }
	before, err := b.ApplyPreview(context.Background())
	if err != nil || len(before.Acks) != 0 {
		t.Fatalf("preview %+v %v", before, err)
	}
	missing = true // the engine went between the question and its answer
	if err := b.ApplyTest(context.Background(), asOwner(s), before.Rev, before.Acks); !errors.Is(err, tgbot.ErrReviewChanged) {
		t.Fatalf("an Apply past a finding nobody was shown: %v", err)
	}
	if s.isAcked("endpoint.engine.amneziawg") || len(fake.snapshot()) != 0 {
		t.Error("the finding was acknowledged, or the router was touched")
	}
	now, err := b.ApplyPreview(context.Background())
	if err != nil || len(now.Acks) != 1 || len(now.Confirms) != 1 {
		t.Fatalf("preview %+v %v", now, err)
	}
	if err := b.ApplyTest(context.Background(), asOwner(s), now.Rev, now.Acks); err != nil {
		t.Fatalf("an Apply with everything shown: %v", err)
	}
}
