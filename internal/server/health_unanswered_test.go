package server

import (
	"testing"

	"wayhop/internal/health"
)

func TestAConnectionThatNeverAnsweredIsDown(t *testing.T) {
	for _, c := range []struct {
		state, want string
		noAnswer    bool
	}{
		{"unknown", "down", true},
		{"unknown", "unknown", false}, // not measured yet
		{"alive", "alive", true},      // it worked: the router's own internet is as likely
	} {
		v := health.View{State: c.state, NoAnswer: c.noAnswer}
		if sayUnanswered(&v); v.State != c.want {
			t.Errorf("%s, no answer %v: said %s, want %s", c.state, c.noAnswer, v.State, c.want)
		}
	}
}
