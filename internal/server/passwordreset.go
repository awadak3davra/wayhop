package server

import (
	"crypto/rand"
	"errors"
	"strings"

	"wayhop/internal/config"
)

// PanelPasswordSet says why `wayhop reset-password` has nothing to reset, or nil.
func PanelPasswordSet(auth config.Auth) error {
	switch {
	case auth.Disabled:
		return errors.New("this panel runs without a password; set one in the panel: Settings, Account")
	case auth.Username == "" || auth.PasswordHash == "":
		return errors.New("no password has been set yet; restart WayHop and open the panel within 30 minutes to set it")
	}
	return nil
}

// NewPanelPassword gives the panel's account in cfg a new random password and returns it. The account
// is never left without one: with none, whoever opened the panel first would take it. The name and the
// API tokens stay; the remembered browsers go, since each belongs to the stored password
// (credentialMark).
func NewPanelPassword(cfg *config.Config) (string, error) {
	if err := PanelPasswordSet(cfg.Auth); err != nil {
		return "", err
	}
	raw := strings.ToLower(rand.Text()[:16]) // 80 bits
	password := raw[:4] + "-" + raw[4:8] + "-" + raw[8:12] + "-" + raw[12:]
	salt := make([]byte, authSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	cfg.Auth.PasswordHash = encodePasswordRecord(password, salt)
	return password, nil
}
