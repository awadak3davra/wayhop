package tgbot

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"time"
)

// shown is the last message sent or edited, with its number.
func (h *harness) shown() (text string, kb [][]InlineButton, msg int64) {
	h.t.Helper()
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	for i := len(h.api.calls) - 1; i >= 0; i-- {
		c := h.api.calls[i]
		if c.Method != "sendMessage" && c.Method != "editMessageText" {
			continue
		}
		var body struct {
			Text        string   `json:"text"`
			MessageID   int64    `json:"message_id"`
			ReplyMarkup Keyboard `json:"reply_markup"`
		}
		if err := json.Unmarshal(c.Raw, &body); err != nil {
			h.t.Fatal(err)
		}
		if body.MessageID == 0 {
			body.MessageID = c.ID
		}
		return body.Text, body.ReplyMarkup.Rows, body.MessageID
	}
	h.t.Fatal("nothing was shown")
	return "", nil, 0
}

// find is the button of the last message whose text contains label.
func (h *harness) find(label string) (InlineButton, bool) {
	h.t.Helper()
	_, kb, _ := h.shown()
	for _, row := range kb {
		for _, b := range row {
			if strings.Contains(b.Text, label) {
				return b, true
			}
		}
	}
	return InlineButton{}, false
}

func (h *harness) button(label string) InlineButton {
	h.t.Helper()
	b, ok := h.find(label)
	if !ok {
		text, kb, _ := h.shown()
		h.t.Fatalf("no %q button under %q: %+v", label, text, kb)
	}
	return b
}

// pressOn presses data in one message as one person.
func (h *harness) pressOn(chat, user, msg int64, data string) {
	h.bot.dispatch(context.Background(), Update{CallbackQuery: &CallbackQuery{
		ID: "q1", From: User{ID: user, FirstName: "Sam"}, Data: data,
		Message: &Message{MessageID: msg, Chat: Chat{ID: chat, Type: "private"}},
	}})
	h.settle()
}

func (h *harness) settle() {
	h.bot.wg.Wait()
	h.bot.actions.Wait()
}

// tap presses the button with label in the last message.
func (h *harness) tap(chat int64, label string) {
	h.t.Helper()
	_, _, msg := h.shown()
	h.pressOn(chat, chat, msg, h.button(label).CallbackData)
}

func (h *harness) typePIN(chat int64, pin string) {
	h.t.Helper()
	for _, d := range pin {
		h.tap(chat, string(d))
	}
	h.tap(chat, "✅")
}

// send delivers a private message.
func (h *harness) send(m *Message) {
	m.Date, m.Chat.Type = testNow.Unix(), "private"
	m.From = &User{ID: m.Chat.ID, FirstName: "Sam", LanguageCode: "en"}
	if m.MessageID == 0 {
		m.MessageID = 7000
	}
	h.bot.handle(context.Background(), Update{Message: m})
	h.settle()
}

func (h *harness) sendText(chat int64, text string) {
	h.send(&Message{Chat: Chat{ID: chat}, Text: text})
}

func (h *harness) sendFile(chat int64, name string, data []byte) {
	h.api.mu.Lock()
	if h.api.files == nil {
		h.api.files = map[string][]byte{}
	}
	h.api.files["f1"] = data
	h.api.mu.Unlock()
	h.send(&Message{Chat: Chat{ID: chat}, Document: &Document{FileID: "f1", FileName: name, FileSize: int64(len(data))}})
}

// everything the bot said or logged, to look for a secret in.
func (h *harness) said() string {
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	var b strings.Builder
	for _, c := range h.api.calls {
		b.Write(c.Raw)
	}
	return b.String()
}

func (h *harness) lastAnswer() string {
	h.t.Helper()
	a := h.api.callsTo("answerCallbackQuery")
	if len(a) == 0 {
		h.t.Fatal("no press was answered")
	}
	s, _ := a[len(a)-1].Params["text"].(string)
	return s
}

// fieldNames lists every field of the values' types, nested ones included, as Type.Field.
func fieldNames(vals ...any) []string {
	var out []string
	seen := map[reflect.Type]bool{}
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for t.Kind() == reflect.Slice || t.Kind() == reflect.Pointer || t.Kind() == reflect.Map {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct || seen[t] || t == reflect.TypeFor[time.Time]() {
			return
		}
		seen[t] = true
		for i := range t.NumField() {
			out = append(out, t.Name()+"."+t.Field(i).Name)
			walk(t.Field(i).Type)
		}
	}
	for _, v := range vals {
		walk(reflect.TypeOf(v))
	}
	return out
}
