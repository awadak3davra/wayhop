package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wayhop/internal/updatetx"
)

// A phone that locks its screen during the download ends its request, not the update: the status goes on
// saying that one is under way, a second press is refused at once, and a failure nobody was there to
// hear is kept for the page and the bot.
func TestAnUpdateOutlivesThePageThatAskedForIt(t *testing.T) {
	s, _ := txServer(t)
	started, end := make(chan struct{}), make(chan error)
	s.selfSwap = func(ctx context.Context, _, tag, _ string, _ func(string) error) (string, error) {
		close(started)
		err := <-end
		if ctx.Err() != nil {
			t.Error("the download was cut off with the page")
		}
		return tag, err
	}
	post := func(ctx context.Context) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleSelfUpdate(w, httptest.NewRequest(http.MethodPost, "/api/updater/self/install", strings.NewReader(`{"version":"v99.0.0"}`)).WithContext(ctx))
		return w
	}
	ctx, leave := context.WithCancel(t.Context())
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- post(ctx) }()
	select {
	case <-started:
	case w := <-done:
		t.Skipf("this host's package manager owns the test binary or did not say: %s", w.Body)
	case <-time.After(20 * time.Second):
		t.Fatal("the update did not start")
	}
	if w := post(t.Context()); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "still being judged") {
		t.Errorf("a second press: %d %s", w.Code, w.Body)
	}
	if out := s.selfStatus(t.Context()); out["update_pending"] != true {
		t.Errorf("the status does not say an update is under way: %v", out)
	}
	leave()
	end <- errors.New("download wayhop-arm64: unexpected EOF")
	<-done
	r, ok := updatetx.ReadResult(s.updateDir())
	if !ok || r.Result != "failed" || r.To != "v99.0.0" || r.By != "panel" {
		t.Errorf("the failure was not kept: %v %+v", ok, r)
	}
	_, words := s.lastUpdate(time.Now())
	if said := words.In(asWritten); !strings.Contains(said, "could not be downloaded, and nothing was changed") {
		t.Errorf("told as %q", said)
	}

	// Whoever stayed was told in the answer, and it is not told again.
	updatetx.Clear(s.updateDir())
	if err := (updatetx.Result{Result: "ok", To: "v1"}).Write(s.updateDir()); err != nil {
		t.Fatal(err)
	}
	started = make(chan struct{})
	go func() { done <- post(t.Context()) }()
	end <- errors.New("download wayhop-arm64: unexpected EOF")
	if w := <-done; w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "unexpected EOF") {
		t.Errorf("the asker who stayed: %d %s", w.Code, w.Body)
	}
	if r, _ := updatetx.ReadResult(s.updateDir()); r.Result != "ok" {
		t.Errorf("a failure that was told is recorded as well: %+v", r)
	}
}
