package server

import (
	"net/http"
	"testing"
)

// What a phone does to a sign-in: a capital first letter, a space after a suggestion, the line break of a
// copied line. Each was "wrong username or password", and five of them locked the owner out for five
// minutes. None of it widens what gets in: a stored password has no space at either end.
func TestSignInForgivesWhatAKeyboardAdds(t *testing.T) {
	_, handler, _ := authTestServer(t)
	cookie, csrf := setupAuth(t, handler, false, nil)
	login := func(user, password string) int {
		body := `{"username":"` + user + `","password":"` + password + `"}`
		return authRequest(t, handler, http.MethodPost, "/api/auth/login", body, nil, "", false).Code
	}
	for _, typed := range [][2]string{
		{"Operator", authTestPassword}, {"OPERATOR", authTestPassword}, {"operator ", authTestPassword},
		{"operator", authTestPassword + " "}, {"operator", " " + authTestPassword}, {" Operator ", authTestPassword + `\r\n`},
	} {
		if code := login(typed[0], typed[1]); code != http.StatusOK {
			t.Errorf("login %q / %q = %d", typed[0], typed[1], code)
		}
	}
	for _, typed := range [][2]string{
		{"operato", authTestPassword}, {"oper ator", authTestPassword}, {"", authTestPassword},
		{"operator", "Correct horse battery staple"}, {"operator", "correct  horse battery staple"}, {"operator", " "},
	} {
		if code := login(typed[0], typed[1]); code != http.StatusUnauthorized {
			t.Errorf("login %q / %q = %d, want 401", typed[0], typed[1], code)
		}
		login("operator", authTestPassword) // clears the count, so each case is judged by itself
	}

	// The session carries the stored name, whatever was typed.
	in := authRequest(t, handler, http.MethodPost, "/api/auth/login", `{"username":"OPERATOR ","password":"`+authTestPassword+`"}`, nil, "", false)
	if name := authResponse(t, in)["principal"]; name != authTestUser {
		t.Errorf("signed in as %v", name)
	}

	// The other two places that ask for the current password.
	token := authRequest(t, handler, http.MethodPost, "/api/tokens", `{"name":"script","scope":"read","password":"`+authTestPassword+` "}`, cookie, csrf, false)
	if token.Code != http.StatusOK && token.Code != http.StatusCreated {
		t.Errorf("token = %d %s", token.Code, token.Body)
	}
	change := authRequest(t, handler, http.MethodPost, "/api/auth/password", `{"current_password":" `+authTestPassword+`","new_password":"`+authNewPassword+`"}`, cookie, csrf, false)
	if change.Code != http.StatusOK {
		t.Errorf("password change = %d %s", change.Code, change.Body)
	}
	// A new one is still refused with a space at its end: it is asked twice, and would differ from what was meant.
	in = authRequest(t, handler, http.MethodPost, "/api/auth/login", `{"username":"operator","password":"`+authNewPassword+`"}`, nil, "", false)
	var fresh *http.Cookie
	if cookies := in.Result().Cookies(); len(cookies) > 0 {
		fresh = cookies[0]
	}
	csrf, _ = authResponse(t, in)["csrf_token"].(string)
	change = authRequest(t, handler, http.MethodPost, "/api/auth/password", `{"current_password":"`+authNewPassword+`","new_password":"`+authTestPassword+` "}`, fresh, csrf, false)
	if change.Code != http.StatusBadRequest {
		t.Errorf("a new password with a space at its end = %d", change.Code)
	}
}
