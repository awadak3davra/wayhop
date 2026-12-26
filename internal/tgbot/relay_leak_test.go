package tgbot

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A failed call named the Bot API server's whole address. The bot token was taken out of it, but a
// relay's own key stands in the same address (its path, or the user name before the host), and the
// text goes to the log on every failed poll.
func TestAFailedCallNamesNoRelayKey(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	base := strings.Replace(dead.URL, "http://", "http://RelayUser-SeCrEt0046:RelayPass-SeCrEt0046@", 1) + "/RelayPath-SeCrEt0046"
	_, err := NewClient(base, "123456789:AAH-botSecret0046", nil).GetMe(context.Background())
	if err == nil {
		t.Fatal("want an error from a closed server")
	}
	if strings.Contains(err.Error(), "eCrEt0046") || strings.Contains(err.Error(), "botSecret0046") {
		t.Errorf("the error names a key: %v", err)
	}
	if !strings.Contains(err.Error(), "telegram getMe") || !strings.Contains(err.Error(), "dial tcp") {
		t.Errorf("the error must still say what failed and why: %v", err)
	}
}
