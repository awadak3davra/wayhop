package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/store"
)

// DELETE /api/routing/{id} answers an undo token; POST /api/routing/restore with the tokens puts the
// lists back where they stood. A token works once, and an unknown one is refused.
func TestRoutingRestore_UndoesDeletesThroughTheAPI(t *testing.T) {
	s, _ := sharehandlers_server(t)
	if err := s.store.UpsertEndpoint(profilehandlers_endpoint("e1", "E1")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b", "c"} {
		if err := s.store.UpsertRoutingList(model.RoutingList{ID: id, Name: id, Outbound: "e1", Enabled: true, Manual: []string{id + ".example"}}); err != nil {
			t.Fatal(err)
		}
	}
	want := s.store.Profile().RoutingLists
	del := func(id string) string {
		t.Helper()
		w := rev_req(s.handleDeleteRoutingList, http.MethodDelete, "", id, "")
		if w.Code != http.StatusOK {
			t.Fatalf("delete %s: %d %s", id, w.Code, w.Body.String())
		}
		var body struct{ Undo string }
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if len(body.Undo) != 32 {
			t.Fatalf("delete %s: no undo token: %s", id, w.Body.String())
		}
		return body.Undo
	}
	tokens := []string{del("a"), del("c")}
	restore := func(tokens []string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]any{"tokens": tokens})
		return rev_req(s.handleRoutingRestore, http.MethodPost, "", "", string(b))
	}
	if w := restore([]string{"0123456789abcdef0123456789abcdef"}); w.Code != http.StatusGone {
		t.Fatalf("unknown token: %d %s", w.Code, w.Body.String())
	}
	if w := restore(tokens); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"restored"`) {
		t.Fatalf("restore: %d %s", w.Code, w.Body.String())
	}
	if got := s.store.Profile().RoutingLists; !reflect.DeepEqual(got, want) {
		t.Fatalf("restored lists = %+v, want %+v", got, want)
	}
	if w := restore(tokens); w.Code != http.StatusGone {
		t.Fatalf("a token used twice: %d %s", w.Code, w.Body.String())
	}
}

// The box forgets an entry after its TTL and never holds more than its cap.
func TestRoutingUndoBox_ExpiresAndCaps(t *testing.T) {
	var b routingUndoBox
	now := time.Now()
	old := b.put(storeRemoved("old"), now.Add(-routingUndoTTL-time.Second))
	if _, ok := b.take([]string{old}, now); ok {
		t.Fatal("an expired token was honoured")
	}
	first := b.put(storeRemoved("first"), now)
	for i := 0; i < routingUndoCap; i++ {
		b.put(storeRemoved("x"), now.Add(time.Duration(i+1)*time.Millisecond))
	}
	if len(b.m) > routingUndoCap {
		t.Fatalf("box holds %d > cap %d", len(b.m), routingUndoCap)
	}
	if _, ok := b.take([]string{first}, now); ok {
		t.Fatal("the oldest entry should have been dropped at the cap")
	}
}

func storeRemoved(id string) store.RemovedRoutingList {
	return store.RemovedRoutingList{List: model.RoutingList{ID: id}}
}
