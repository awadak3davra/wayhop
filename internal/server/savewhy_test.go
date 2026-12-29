package server

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"syscall"
	"testing"

	"wayhop/internal/config"
)

// A password, a token or "no password" that could not be stored says why, without a path on the router: the
// panel tells a full disk from one that is read-only by it.
func TestARefusedCredentialSaysWhyItWasNotStored(t *testing.T) {
	why := fmt.Errorf("write config: %w", &fs.PathError{Op: "open", Path: "/etc/wayhop/config.json.tmp", Err: syscall.EROFS})
	if got := saveCause(errors.New("no path for the configuration")); got != "no path for the configuration" {
		t.Errorf("cause %q", got)
	}
	s, handler, _ := authTestServer(t)
	save := s.auth.save
	refuse := func(config.Auth) error { return why }
	refused := func(what, method, path, body string, cookie *http.Cookie, csrf string) {
		t.Helper()
		s.auth.save = refuse
		defer func() { s.auth.save = save }()
		w := authRequest(t, handler, method, path, body, cookie, csrf, false)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), ": "+syscall.EROFS.Error()+`"`) || strings.Contains(w.Body.String(), "/etc/") {
			t.Errorf("%s = %d %s", what, w.Code, w.Body)
		}
	}
	refused("setup", http.MethodPost, "/api/auth/setup", `{"username":"operator","password":"`+authTestPassword+`"}`, nil, "")
	refused("no password", http.MethodPost, "/api/auth/setup", `{"skip":true}`, nil, "")
	cookie, csrf := setupAuth(t, handler, false, nil)
	refused("password change", http.MethodPost, "/api/auth/password", `{"current_password":"`+authTestPassword+`","new_password":"`+authNewPassword+`"}`, cookie, csrf)
	token := `{"name":"script","scope":"read","password":"` + authTestPassword + `"}`
	refused("token", http.MethodPost, "/api/tokens", token, cookie, csrf)
	id, _ := authResponse(t, authRequest(t, handler, http.MethodPost, "/api/tokens", token, cookie, csrf, false))["id"].(string)
	refused("token removal", http.MethodDelete, "/api/tokens/"+id, "", cookie, csrf)
}
