package tgbot

import (
	"context"
	"testing"
	"time"
)

// slowDecision is a backend whose Keep and Roll back take a while, as the real ones do (a save, a
// rollback of the whole plane), and that reports what became of the context it was given.
type slowDecision struct {
	*fakeBackend
	started  chan struct{}
	release  chan struct{}
	ctxErrCh chan error
}

func (s slowDecision) run(ctx context.Context) error {
	close(s.started)
	<-s.release
	s.ctxErrCh <- ctx.Err()
	return ctx.Err()
}

func (s slowDecision) ConfirmApply(ctx context.Context, _ Actor, _ string) error  { return s.run(ctx) }
func (s slowDecision) RollbackApply(ctx context.Context, _ Actor, _ string) error { return s.run(ctx) }

// The bot is restarted whenever its token, API server or route is saved in the panel, and stopped
// with the daemon. Keep and Roll back ran on the bot's own context, so that stop cancelled a Keep
// while it saved, or a Roll back part-way through undoing the test. They run detached, under their
// own time limit, as Apply, the routing switch and an install do.
func TestADecisionOutlivesTheBotsStop(t *testing.T) {
	for _, data := range []string{cbKeep + "w1", cbRollback + "w1"} {
		h := newHarness(t, owner)
		h.be.pulse.FailSafe = FailSafePulse{Pending: true, Live: true, Phase: "armed", SecondsLeft: 120, Window: "w1"}
		be := slowDecision{fakeBackend: h.be, started: make(chan struct{}), release: make(chan struct{}), ctxErrCh: make(chan error, 1)}
		h.bot.be = be
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			h.bot.handle(ctx, Update{CallbackQuery: &CallbackQuery{
				ID: "q1", From: User{ID: 500, FirstName: "Sam"}, Data: data,
				Message: &Message{MessageID: 99, Chat: Chat{ID: 500, Type: "private"}},
			}})
			h.bot.wg.Wait()
			h.bot.actions.Wait()
			close(done)
		}()
		select {
		case <-be.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the decision never reached the daemon", data)
		}
		cancel() // the bot stops while the daemon is at work
		close(be.release)
		select {
		case err := <-be.ctxErrCh:
			if err != nil {
				t.Fatalf("%s: the decision's context was cancelled by the bot's stop: %v", data, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the decision never finished", data)
		}
		<-done
	}
}

// The decision runs outside the handlers the bot's stop waits for: held in one, a Roll back under way
// kept the bot's restart, and the panel's Telegram page with it, waiting the stop's ten seconds out.
func TestADecisionDoesNotHoldTheBotsStop(t *testing.T) {
	h := newHarness(t, owner)
	h.be.pulse.FailSafe = FailSafePulse{Pending: true, Live: true, Phase: "armed", SecondsLeft: 120, Window: "w1"}
	be := slowDecision{fakeBackend: h.be, started: make(chan struct{}), release: make(chan struct{}), ctxErrCh: make(chan error, 1)}
	h.bot.be = be
	h.bot.handle(context.Background(), Update{CallbackQuery: &CallbackQuery{
		ID: "q1", From: User{ID: 500, FirstName: "Sam"}, Data: cbRollback + "w1",
		Message: &Message{MessageID: 99, Chat: Chat{ID: 500, Type: "private"}},
	}})
	select {
	case <-be.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the decision never reached the daemon")
	}
	stopped := make(chan struct{})
	go func() { h.bot.wg.Wait(); close(stopped) }() // what Run waits for when the bot stops
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("the handlers are still busy while the daemon rolls back: the bot's stop would wait for it")
	}
	close(be.release)
	<-be.ctxErrCh
	h.bot.actions.Wait()
}
