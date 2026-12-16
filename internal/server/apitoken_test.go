package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

func tokenRequest(t *testing.T, h http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	r.Host = "localhost"
	r.RemoteAddr = "192.0.2.20:4242"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func makeToken(t *testing.T, h http.Handler, cookie *http.Cookie, csrf, name, scope string) string {
	t.Helper()
	body := `{"name":"` + name + `","scope":"` + scope + `","password":"` + authTestPassword + `"}`
	w := authRequest(t, h, http.MethodPost, "/api/tokens", body, cookie, csrf, false)
	if w.Code != http.StatusCreated {
		t.Fatalf("create %s token = %d %s", scope, w.Code, w.Body.String())
	}
	tok, _ := authResponse(t, w)["token"].(string)
	if !strings.HasPrefix(tok, apiTokenPrefix) {
		t.Fatalf("token = %q", tok)
	}
	return tok
}

func TestAPITokenLifecycle(t *testing.T) {
	s, h, cfgPath := authTestServer(t)
	cookie, csrf := setupAuth(t, h, false, nil)

	// The password is asked for, and a wrong one counts like a wrong login.
	bad := authRequest(t, h, http.MethodPost, "/api/tokens", `{"name":"x","scope":"read","password":"wrong password!"}`, cookie, csrf, false)
	if bad.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d", bad.Code)
	}
	if w := authRequest(t, h, http.MethodPost, "/api/tokens", `{"name":"x","scope":"admin","password":"`+authTestPassword+`"}`, cookie, csrf, false); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown scope = %d", w.Code)
	}
	read := makeToken(t, h, cookie, csrf, "grafana", apiScopeRead)
	write := makeToken(t, h, cookie, csrf, "home assistant", apiScopeWrite)

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), read) || !strings.Contains(string(raw), apiTokenHash(read)) {
		t.Fatal("config.json must keep the token's hash and never the token")
	}

	cases := []struct {
		name, method, path, body, token string
		want                            int
	}{
		{"read reads state", "GET", "/api/system", "", read, 200},
		{"read reads the API description", "GET", "/api/routes", "", read, 200},
		{"read cannot read the profile (keys)", "GET", "/api/profile", "", read, 403},
		{"read cannot read the config", "GET", "/api/config", "", read, 403},
		{"read cannot export a backup", "GET", "/api/backup", "", read, 403},
		{"read cannot change anything", "POST", "/api/routing/switch", `{}`, read, 403},
		{"write reads the profile", "GET", "/api/profile", "", write, 200},
		{"write reaches a mutation without CSRF", "PATCH", "/api/endpoints/none", `{"enabled":true}`, write, 404},
		{"write cannot list tokens", "GET", "/api/tokens", "", write, 403},
		{"write cannot make a token", "POST", "/api/tokens", `{}`, write, 403},
		{"write cannot change the password", "POST", "/api/auth/password", `{}`, write, 403},
		{"unknown token", "GET", "/api/system", "", apiTokenPrefix + "nope", 401},
		{"no prefix", "GET", "/api/system", "", "Zm9v", 401},
	}
	for _, c := range cases {
		if w := tokenRequest(t, h, c.method, c.path, c.body, c.token); w.Code != c.want {
			t.Errorf("%s: %s %s = %d, want %d: %s", c.name, c.method, c.path, w.Code, c.want, w.Body.String())
		}
	}

	// A request that carries a token is judged by it alone, not by a session cookie beside it.
	r := httptest.NewRequest(http.MethodGet, "/api/profile", nil)
	r.Host, r.RemoteAddr = "localhost", "192.0.2.20:1"
	r.AddCookie(cookie)
	r.Header.Set("Authorization", "Bearer "+read)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("read token + session cookie on /api/profile = %d", w.Code)
	}
	// Another scheme is not a token: a reverse proxy asking for Basic auth makes the browser send it
	// with every request, and the session cookie still decides (a 401 here locked the panel out).
	r.Header.Set("Authorization", "Basic Zm9vOmJhcg==")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("Basic Authorization + session cookie = %d %s", w.Code, w.Body)
	}
	r.Header.Set("Authorization", "Bearer ")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("an empty Bearer token + session cookie = %d", w.Code)
	}

	// The list carries no hash, and shows when a token was last used.
	list := authResponse(t, authRequest(t, h, http.MethodGet, "/api/tokens", "", cookie, "", false))
	toks, _ := list["tokens"].([]any)
	if len(toks) != 2 {
		t.Fatalf("tokens = %v", list)
	}
	first := toks[0].(map[string]any)
	if _, ok := first["hash"]; ok || first["last_used"] == nil {
		t.Fatalf("token view = %v", first)
	}
	if cfg := authResponse(t, authRequest(t, h, http.MethodGet, "/api/config", "", cookie, "", false)); strings.Contains(
		func() string { b, _ := cfg["auth"].(map[string]any); return strings.Join(tokenKeys(b), ",") }(), "tokens") {
		t.Fatal("GET /api/config must not carry the tokens")
	}

	// A password change keeps the tokens.
	pw := authRequest(t, h, http.MethodPost, "/api/auth/password",
		`{"current_password":"`+authTestPassword+`","new_password":"another long password"}`, cookie, csrf, false)
	if pw.Code != http.StatusOK {
		t.Fatalf("password change = %d %s", pw.Code, pw.Body.String())
	}
	if w := tokenRequest(t, h, "GET", "/api/system", "", read); w.Code != 200 {
		t.Fatalf("read token after a password change = %d", w.Code)
	}
	cookie = pw.Result().Cookies()[0]
	csrf, _ = authResponse(t, pw)["csrf_token"].(string)

	// Deleted, it stops working at once.
	id := first["id"].(string)
	if w := authRequest(t, h, http.MethodDelete, "/api/tokens/"+id, "", cookie, csrf, false); w.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", w.Code, w.Body.String())
	}
	if w := tokenRequest(t, h, "GET", "/api/system", "", read); w.Code != 401 {
		t.Fatalf("deleted token = %d", w.Code)
	}
	if got := len(s.authCredentials().Tokens); got != 1 {
		t.Fatalf("tokens left = %d", got)
	}
}

func tokenKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestReadTokenSeesNoSecret walks every route a read-scope token reaches, on a router holding one
// secret of every kind, and looks for each secret in every answer.
func TestReadTokenSeesNoSecret(t *testing.T) {
	s, h, _ := authTestServer(t)
	cookie, csrf := setupAuth(t, h, false, nil)
	secrets := map[string]string{
		"wireguard private key": "test-private-key-SeCrEt0042",
		"vless uuid":            "6f1c2a9e-0b7d-4e55-9a4c-3f2d1e0c9b8a",
		"subscription link":     "https://sub.example.net/api/v1/client/subscribe?token=SuBsEcReT0042",
		"telegram token":        "123456789:AAH-telegramSecretValue0042",
		"watchdog url":          "https://hooks.example.net/notify/WaTcHdOgSeCrEt",
		"clash secret":          "ClashSecret0042",
		"warp token":            "WarpToken-SeCrEt0042",
		"warp key":              "WarpKey-SeCrEt0042",
		"warp device id":        "WarpDevice-SeCrEt0042",
	}
	if err := s.store.UpsertEndpoint(model.Endpoint{ID: "wg1", Name: "Home WG", Engine: "native", Protocol: "wireguard",
		Server: "203.0.113.7", Port: 51820, Params: map[string]any{"private_key": secrets["wireguard private key"], "peer_public_key": "x"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertEndpoint(model.Endpoint{ID: "vl1", Name: "Proxy", Engine: "singbox", Protocol: "vless",
		Server: "203.0.113.8", Port: 443, Params: map[string]any{"uuid": secrets["vless uuid"]}}); err != nil {
		t.Fatal(err)
	}
	s.cfgMu.Lock()
	s.cfg.Subscription.URL = secrets["subscription link"]
	s.cfg.Telegram.Token = secrets["telegram token"]
	s.cfg.Watchdog.NotifyURL = secrets["watchdog url"]
	s.cfg.Clash.Secret = secrets["clash secret"]
	s.cfg.Warp = &config.WarpAccount{ID: secrets["warp device id"], Token: secrets["warp token"], PrivateKey: secrets["warp key"]}
	s.cfgMu.Unlock()
	read := makeToken(t, h, cookie, csrf, "monitor", apiScopeRead)
	write := makeToken(t, h, cookie, csrf, "other", apiScopeWrite)
	creds := s.authCredentials()
	secrets["password hash"] = creds.PasswordHash
	secrets["write token"] = write
	for _, tk := range creds.Tokens {
		secrets["token hash "+tk.Name] = tk.Hash
	}

	walked := 0
	for _, ri := range s.routes {
		if ri.Class != authRouteRead {
			continue
		}
		method, path, _ := strings.Cut(ri.Pattern, " ")
		if method != http.MethodGet {
			t.Errorf("read route %s is not a GET", ri.Pattern)
			continue
		}
		path = strings.ReplaceAll(path, "{id}", "wg1")
		w := tokenRequest(t, h, method, path, "", read)
		if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
			t.Errorf("%s with a read token = %d", ri.Pattern, w.Code)
		}
		body := w.Body.String()
		for kind, secret := range secrets {
			if secret != "" && strings.Contains(body, secret) {
				t.Errorf("%s shows the %s to a read-only token", ri.Pattern, kind)
			}
		}
		walked++
	}
	if walked < 25 {
		t.Fatalf("walked %d read routes", walked)
	}
}
