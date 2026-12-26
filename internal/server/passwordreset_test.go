package server

import (
	"testing"

	"wayhop/internal/config"
)

func TestNewPanelPassword(t *testing.T) {
	salt := []byte("0123456789abcdef")
	old := config.Auth{Username: "operator", PasswordHash: encodePasswordRecord("the forgotten one", salt),
		Tokens: []config.APIToken{{Name: "script"}}}
	cfg := &config.Config{Auth: old}
	password, err := NewPanelPassword(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !validNewCredential(authCredentialRequest{Username: old.Username, Password: password}) {
		t.Fatal("the new password does not meet the panel's own policy")
	}
	if !verifyPasswordRecord(password, cfg.Auth.PasswordHash) || verifyPasswordRecord("the forgotten one", cfg.Auth.PasswordHash) {
		t.Fatal("the stored record is not the new password's")
	}
	if cfg.Auth.Username != old.Username || len(cfg.Auth.Tokens) != 1 {
		t.Fatalf("the name and the tokens must stay: %q, %d tokens", cfg.Auth.Username, len(cfg.Auth.Tokens))
	}
	if credentialMark(cfg.Auth) == credentialMark(old) {
		t.Fatal("browsers remembered under the old password would still sign in")
	}
	if again, err := NewPanelPassword(cfg); err != nil || again == password {
		t.Fatalf("a second reset gave the same password (%v)", err)
	}
	for name, auth := range map[string]config.Auth{"never set": {}, "runs without one": {Disabled: true}} {
		c := &config.Config{Auth: auth}
		if _, err := NewPanelPassword(c); err == nil || c.Auth.PasswordHash != "" {
			t.Errorf("%s: a password was made up (%v)", name, err)
		}
	}
}
