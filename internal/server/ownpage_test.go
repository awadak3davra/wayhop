package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// On a panel without a password another website cannot make the router ping or look up a host of its
// choosing. The empty target is refused with 400 by the handler itself, so nothing is dialled here.
func TestAnotherWebsiteCannotStartACheck(t *testing.T) {
	const browser = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
	_, handler, _ := authTestServer(t)
	get := func(path, agent, page string, cookies []*http.Cookie) int {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
		r.RemoteAddr = "192.0.2.7:50000"
		r.Header.Set("User-Agent", agent)
		if page != "" {
			r.Header.Set("X-WayHop-Page", page)
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if skip := authRequest(t, handler, http.MethodPost, "/api/auth/setup", `{"skip":true}`, nil, "", false); skip.Code != http.StatusCreated {
		t.Fatalf("no password: %d %s", skip.Code, skip.Body.String())
	}
	paths := []string{"/api/diagnostics/trace?domain=", "/api/netdiag/stream?tool=ping&target="}
	for _, p := range paths {
		if got := get(p, browser, "", nil); got != http.StatusForbidden {
			t.Errorf("%s from a browser that does not say it is the panel's page = %d, want 403", p, got)
		}
		if got := get(p, browser, "1", nil); got != http.StatusBadRequest {
			t.Errorf("%s from the panel's page = %d, want 400 of the check itself", p, got)
		}
		if got := get(p, "curl/8.9.1", "", nil); got != http.StatusBadRequest {
			t.Errorf("%s from a script = %d, want 400 of the check itself", p, got)
		}
	}
	if got := get("/api/profile", browser, "", nil); got != http.StatusOK {
		t.Errorf("a read that starts nothing = %d, want 200", got)
	}
	// With a password the session cookie is what another website's request does not bring.
	set := authRequest(t, handler, http.MethodPost, "/api/auth/setup", authSetupBody, nil, "", false)
	if set.Code != http.StatusCreated {
		t.Fatalf("a password: %d %s", set.Code, set.Body.String())
	}
	for _, p := range paths {
		if got := get(p, browser, "", nil); got != http.StatusUnauthorized {
			t.Errorf("%s without a session = %d, want 401", p, got)
		}
		if got := get(p, browser, "", set.Result().Cookies()); got != http.StatusBadRequest {
			t.Errorf("%s with a session = %d, want 400 of the check itself", p, got)
		}
	}
}
