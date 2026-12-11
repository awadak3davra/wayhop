package tgbot

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// An answer to getUpdates too large to take in was asked for again unchanged, for good: the offset
// never moved, and nothing after it was read, the owner's Keep included. Anybody can write to a bot,
// so anybody could build such a backlog while the router was offline. The bot now asks for a bounded
// batch, asks for fewer when the answer is still too large, and steps over one update that is too
// large on its own.
func TestRun_AnAnswerTooLargeDoesNotStopTheBot(t *testing.T) {
	h := newHarness(t, owner)
	h.api.on("getMe", func(map[string]any) (int, string) {
		return 200, `{"ok":true,"result":{"id":1,"is_bot":true,"first_name":"Home","username":"home_wayhop_bot"}}`
	})
	huge := `{"ok":true,"result":[{"update_id":5,"message":{"message_id":1,"date":1,"chat":{"id":900,"type":"private"},"text":"` +
		strings.Repeat("x", maxResponseBytes) + `"}}]}`
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var limits, offsets []float64
	h.api.on("getUpdates", func(p map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()
		limit, _ := p["limit"].(float64)
		offset, _ := p["offset"].(float64)
		limits, offsets = append(limits, limit), append(offsets, offset)
		switch {
		case offset <= 5:
			return 200, huge // update 5 alone is over the cap, whatever number is asked for
		case offset == 6:
			return 200, fmt.Sprintf(`{"ok":true,"result":[{"update_id":6,"message":{"message_id":2,"date":%d,"text":"/status","chat":{"id":500,"type":"private"},"from":{"id":500,"first_name":"Sam"}}}]}`, time.Now().Unix())
		}
		for i := 0; i < 500 && len(h.api.callsTo("sendMessage")) == 0; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		return 200, `{"ok":true,"result":[]}`
	})
	done := make(chan struct{})
	go func() { h.bot.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("the bot never got past the oversized answer: asked with limits %v at offsets %v", limits, offsets)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(limits) < 4 || limits[0] != updatesPerPoll {
		t.Fatalf("limits asked %v, want %d first", limits, updatesPerPoll)
	}
	sawOne := false
	for i, l := range limits {
		if l == 1 && offsets[i] <= 5 {
			sawOne = true
		}
	}
	if !sawOne {
		t.Fatalf("limits %v at offsets %v: the bot must come down to one update before it skips one", limits, offsets)
	}
	if got := offsets[len(offsets)-1]; got != 7 {
		t.Fatalf("last offset asked %v, want 7: update 5 skipped, update 6 handled", got)
	}
	if limits[len(limits)-1] != updatesPerPoll {
		t.Fatalf("limits %v: after an answer that was read the bot asks for a full batch again", limits)
	}
	if got := h.sent(); len(got) != 1 || !strings.Contains(got[0], "Degraded") {
		t.Fatalf("the owner's /status behind the oversized update was not answered: %q", got)
	}
}

// One update of a shape this build does not read used to fail the batch it came in, every time.
func TestDecodeUpdates_OneUnreadableUpdateDoesNotHoldTheBatch(t *testing.T) {
	raw := json.RawMessage(`[
		{"update_id":5,"message":{"message_id":1,"date":1,"chat":{"id":500,"type":"private"},"text":"hi"}},
		{"update_id":6,"message":"not an object"},
		{"update_id":7,"callback_query":{"id":"q","from":{"id":500},"data":"d"}},
		{"no_id":true,"message":17}]`)
	ups, err := decodeUpdates(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(ups) != 3 || ups[0].Message == nil || ups[0].Message.Text != "hi" || ups[2].CallbackQuery == nil {
		t.Fatalf("updates %+v, want 5 and 7 read and 6 with its id alone", ups)
	}
	if !ups[1].unread || ups[0].unread || ups[2].unread {
		t.Fatalf("only update 6 is marked as not read, for the log: %+v", ups)
	}
	if u := ups[1]; u.UpdateID != 6 || u.Message != nil || u.CallbackQuery != nil || u.ChannelPost != nil {
		t.Fatalf("update 6 = %+v, want its id and nothing else, so the offset moves past it", u)
	}
	// Nothing to move the offset with is an error: the caller backs off instead of asking in a loop.
	if _, err := decodeUpdates(json.RawMessage(`[{"message":17}]`)); err == nil {
		t.Fatal("a batch with no readable id must be an error")
	}
	if _, err := decodeUpdates(json.RawMessage(`{"not":"a list"}`)); err == nil {
		t.Fatal("a result that is not a list must be an error")
	}
	if ups, err := decodeUpdates(json.RawMessage(`[]`)); err != nil || len(ups) != 0 {
		t.Fatalf("an empty result: %v %v", ups, err)
	}
}

// The first update's id is read from the head of an oversized answer only, never from further in,
// where the text of a message could spell one.
func TestTooLargeAnswerNamesItsFirstUpdateOnlyFromTheHead(t *testing.T) {
	f := newFakeAPI(t)
	pad := strings.Repeat("x", maxResponseBytes)
	body := ""
	f.on("getUpdates", func(map[string]any) (int, string) { return 200, body })
	for _, tt := range []struct {
		name, body string
		id         int64
		have       bool
	}{
		{"at the head", `{"ok":true,"result":[{"update_id":42,"message":{"text":"` + pad + `"}}]}`, 42, true},
		{"spaced", "{ \"ok\" : true , \"result\" : [ { \"update_id\" : 43 , \"x\":\"" + pad + `"}]}`, 43, true},
		{"only inside a text", `{"ok":true,"result":[{"message":{"text":"\"update_id\":99 ` + pad + `"},"update_id":44}]}`, 0, false},
		{"not the Bot API", `<html>"update_id":7` + pad, 0, false},
	} {
		body = tt.body
		_, _, err := f.client().pollUpdates(context.Background(), 0, 0, 1)
		big, ok := err.(*tooLargeError)
		if !ok {
			t.Fatalf("%s: error %v (%T), want the too-large error", tt.name, err, err)
		}
		if big.HaveFirst != tt.have || big.FirstUpdate != tt.id {
			t.Errorf("%s: first update %d (known %v), want %d (%v)", tt.name, big.FirstUpdate, big.HaveFirst, tt.id, tt.have)
		}
		if !strings.Contains(err.Error(), "response larger than") {
			t.Errorf("%s: error text %q", tt.name, err)
		}
	}
}
