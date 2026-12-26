package config

import (
	"strings"
	"testing"
)

// A no-secrets backup carried the Bot API relay's sign-in in its address while it masked the bot
// token beside it. The sign-in is masked; the host stays, and an address without one is unchanged.
func TestTelegramRedactedMasksTheRelaySignIn(t *testing.T) {
	c := Default()
	c.Telegram.Token = "123:abc"
	c.Telegram.APIBase = "https://user:s3cret@relay.example/bot"
	r := c.Redacted()
	if strings.Contains(r.Telegram.APIBase, "s3cret") || strings.Contains(r.Telegram.APIBase, "user") {
		t.Fatalf("the relay sign-in left in a no-secrets copy: %q", r.Telegram.APIBase)
	}
	if r.Telegram.APIBase != "https://***@relay.example/***" {
		t.Fatalf("masked address = %q, want https://***@relay.example/***", r.Telegram.APIBase)
	}
	if c.Telegram.APIBase != "https://user:s3cret@relay.example/bot" {
		t.Fatalf("Redacted changed the config it was taken from: %q", c.Telegram.APIBase)
	}
	c.Telegram.APIBase = "https://api.example.com"
	if r := c.Redacted(); r.Telegram.APIBase != "https://api.example.com" {
		t.Fatalf("an address without a sign-in was changed: %q", r.Telegram.APIBase)
	}
}
