package server

import (
	"context"
	"encoding/json"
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
		"speed test link":       "SpeedFileKey-SeCrEt0042",
		"panel dns token":       "DnsToken-SeCrEt0042",
		"bridge secret":         strings.Repeat("5ec7", 8),
		"list address token":    "ListToken-SeCrEt0042",
		"proxy password":        "ProxyPass-SeCrEt0042",
		"dns profile":           "DohProfile-SeCrEt0042",
		"check address":         "CheckAddress-SeCrEt0042",
		"spare check address":   "SpareCheck-SeCrEt0042",
		"transport path":        "TransportPath-SeCrEt0042",
		"mirror":                "MirrorToken-SeCrEt0042",
		"relay path":            "RelayPath-SeCrEt0042",
		"second subscription":   "SecondSub-SeCrEt0042",
	}
	if err := s.store.UpsertEndpoint(model.Endpoint{ID: "wg1", Name: "Home WG", Engine: "native", Protocol: "wireguard",
		Server: "203.0.113.7", Port: 51820, Params: map[string]any{"private_key": secrets["wireguard private key"], "peer_public_key": "x"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertEndpoint(model.Endpoint{ID: "vl1", Name: "Proxy", Enabled: true, Engine: "singbox", Protocol: "vless",
		Server: "203.0.113.8", Port: 443, Params: map[string]any{"uuid": secrets["vless uuid"]},
		Transport: &model.Transport{Type: "ws", Path: "/" + secrets["transport path"]}}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertEndpoint(model.Endpoint{ID: "so1", Name: "Office", Enabled: true, Engine: "singbox", Protocol: "socks",
		Server: "203.0.113.9", Port: 1080, Params: map[string]any{"username": "u", "password": secrets["proxy password"]}}); err != nil {
		t.Fatal(err)
	}
	listURL := "https://lists.example.net/" + secrets["list address token"] + "/names.srs?token=" + secrets["list address token"]
	p := s.store.Profile()
	p.Groups = append(p.Groups, model.Group{ID: "g1", Name: "Auto", Type: "urltest", Members: []string{"vl1", "so1"},
		Test: &model.Health{URL: "https://check.example.net/" + secrets["check address"], Backup: []string{"https://check.example.org/" + secrets["spare check address"]}}})
	p.RoutingLists = append(p.RoutingLists, model.RoutingList{ID: "l1", Name: "Names", Enabled: true, Outbound: "direct", Source: listURL,
		CIDRSource: listURL, DomainSource: listURL})
	if p.DNS == nil {
		p.DNS = &model.DNSSettings{Enabled: true}
	}
	p.DNS.Servers = append(p.DNS.Servers, model.DNSServer{Tag: "doh", Type: "https", Server: "203.0.113.53", Path: "/" + secrets["dns profile"]})
	if err := s.store.Replace(p); err != nil {
		t.Fatal(err)
	}
	s.cfgMu.Lock()
	s.cfg.Subscription.URL = secrets["subscription link"]
	s.cfg.MoreSubscriptions = []config.Subscription{{ID: "two", Name: "Two", URL: "https://sub.example.org/" + secrets["second subscription"]}}
	s.cfg.Updater.Mirrors = []string{"https://mirror.example.net/" + secrets["mirror"] + "/", "mirror.example.net/" + secrets["mirror"]}
	s.cfg.Telegram.Token = secrets["telegram token"]
	s.cfg.Telegram.APIBase = "https://relay.example.net/" + secrets["relay path"]
	s.cfg.Watchdog.NotifyURL = secrets["watchdog url"]
	s.cfg.Clash.Secret = secrets["clash secret"]
	s.cfg.TelegramBridge = config.TelegramBridge{Enabled: true, Secret: secrets["bridge secret"]}
	s.cfg.PanelTLS = &config.PanelTLS{ACME: &config.PanelACME{Provider: config.PanelACMEDuckDNS, Domain: "home.duckdns.org", Token: secrets["panel dns token"]}}
	s.cfg.Throughput.CustomURL = "https://files.example.net/" + secrets["speed test link"] + "/big.bin?sig=" + secrets["speed test link"]
	s.cfg.Throughput.Sources = []string{s.cfg.Throughput.CustomURL}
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

	logged := captureLog(t)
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
	// The same secrets in what leaves the panel without it: the file for a report, the bot's messages
	// (built from these answers), and the log written meanwhile.
	bot, ctx := tgBackend{s}, context.Background()
	for what, v := range map[string]any{"the support bundle": s.buildSupportBundle(ctx, nil), "the bot's status": bot.Status(ctx),
		"the bot's alerts": bot.Pulse(ctx), "the bot's events": bot.Events(50), "the bot's checks": bot.Diagnose(ctx), "the log": logged.String()} {
		text, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for kind, secret := range secrets {
			if secret != "" && strings.Contains(string(text), secret) {
				t.Errorf("%s shows the %s", what, kind)
			}
		}
	}
}

// A write token saves settings, but not the ones that say who can reach the panel: what it opened there
// would stay open after the token is deleted. A signed-in browser still can.
func TestTokenCannotWidenPanelAccess(t *testing.T) {
	s, h, _ := authTestServer(t)
	cookie, csrf := setupAuth(t, h, false, nil)
	write := makeToken(t, h, cookie, csrf, "scripts", apiScopeWrite)
	body := func(change func(map[string]any)) string {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(tokenRequest(t, h, "GET", "/api/config", "", write).Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		change(m)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for name, change := range map[string]func(map[string]any){
		"allow_any_host":      func(m map[string]any) { m["allow_any_host"] = true },
		"trust_proxy_headers": func(m map[string]any) { m["trust_proxy_headers"] = true },
		"allowed_hosts":       func(m map[string]any) { m["allowed_hosts"] = []string{"panel.example.com"} },
		"listen":              func(m map[string]any) { m["listen"] = "127.0.0.1:8088" },
		"ports.ui":            func(m map[string]any) { m["ports"].(map[string]any)["ui"] = 18099 },
		// What runs here as root is not a script's to choose either.
		"updater.self_repo": func(m map[string]any) { m["updater"].(map[string]any)["self_repo"] = "someone/else" },
		"singbox.bin":       func(m map[string]any) { m["singbox"].(map[string]any)["bin"] = "/tmp/sing-box-other" },
		"core_override (a program)": func(m map[string]any) {
			m["core_override"] = `{"prepend":{"outbounds":[{"type":"tor","tag":"t","executable_path":"/tmp/x"}]}}`
		},
		"core_override (a file)": func(m map[string]any) { m["core_override"] = `{"log":{"output":"/etc/x"}}` },
	} {
		if w := tokenRequest(t, h, "PUT", "/api/config", body(change), write); w.Code != http.StatusForbidden || authResponse(t, w)["code"] != AuthCodeTokenScope {
			t.Errorf("%s by a write token = %d %s", name, w.Code, w.Body)
		}
	}
	if w := tokenRequest(t, h, "PUT", "/api/config", body(func(map[string]any) {}), write); w.Code != http.StatusOK {
		t.Fatalf("an unchanged save by a write token = %d %s", w.Code, w.Body)
	}
	open := body(func(m map[string]any) { m["allowed_hosts"] = []string{"panel.example.com"} })
	if w := authRequest(t, h, http.MethodPut, "/api/config", open, cookie, csrf, false); w.Code != http.StatusOK || len(s.config().AllowedHosts) != 1 {
		t.Fatalf("a signed-in save = %d %s", w.Code, w.Body)
	}
	// Taking it back is no widening: a script may.
	if w := tokenRequest(t, h, "PUT", "/api/config", body(func(m map[string]any) { delete(m, "allowed_hosts") }), write); w.Code != http.StatusOK || len(s.config().AllowedHosts) != 0 {
		t.Fatalf("narrowing by a write token = %d %s", w.Code, w.Body)
	}
}

// Who the Telegram bot obeys is the same question: a bot or a chat a write token let in would keep its
// buttons after the token is deleted. The alerts and the quiet hours a script may set.
func TestTokenCannotLetTelegramIn(t *testing.T) {
	s, h, _ := authTestServer(t)
	cookie, csrf := setupAuth(t, h, false, nil)
	write := makeToken(t, h, cookie, csrf, "scripts", apiScopeWrite)
	const bot = "123456789:AAH-telegramSecretValue0042telegramSec"
	refused := func(method, path, body string) {
		t.Helper()
		if w := tokenRequest(t, h, method, path, body, write); w.Code != http.StatusForbidden || authResponse(t, w)["code"] != AuthCodeTokenScope {
			t.Errorf("%s %s %s by a write token = %d %s", method, path, body, w.Code, w.Body)
		}
	}
	refused("PUT", "/api/telegram", `{"enabled":false,"token":"`+bot+`"}`)
	if s.Telegram().Token != "" {
		t.Fatal("the refused bot token was saved")
	}
	s.cfgMu.Lock()
	s.cfg.Telegram = config.Telegram{Token: bot, Chats: []config.TelegramChat{{ID: 5, Type: "private", Role: config.TelegramViewer}}}
	s.cfgMu.Unlock()
	refused("PUT", "/api/telegram", `{"enabled":true}`)
	refused("PUT", "/api/telegram", `{"enabled":false,"token":"987654321:AAH-telegramSecretValue0042telegramSec","api_base":"https://relay.example.net"}`)
	refused("POST", "/api/telegram/pair", `{"role":"owner"}`)
	refused("PUT", "/api/telegram/chats/5", `{"role":"owner"}`)
	refused("POST", "/api/telegram/strangers/777/allow", `{"role":"owner"}`)
	if got := s.Telegram(); got.Enabled || got.Token != bot || got.APIBase != "" || got.Chats[0].Role != config.TelegramViewer {
		t.Fatalf("a refused request changed the settings: %+v", got.Redacted())
	}
	if w := tokenRequest(t, h, "PUT", "/api/telegram", `{"enabled":false,"quiet_from":"23:00","quiet_to":"07:00"}`, write); w.Code != http.StatusOK || s.Telegram().QuietFrom != "23:00" {
		t.Errorf("quiet hours by a write token = %d %s", w.Code, w.Body)
	}
	if w := authRequest(t, h, http.MethodPut, "/api/telegram/chats/5", `{"role":"owner"}`, cookie, csrf, false); w.Code != http.StatusOK {
		t.Errorf("a signed-in role change = %d %s", w.Code, w.Body)
	}
	if w := tokenRequest(t, h, "DELETE", "/api/telegram/chats/5", "", write); w.Code != http.StatusOK || len(s.Telegram().Chats) != 0 {
		t.Errorf("taking a chat's access away by a write token = %d %s", w.Code, w.Body)
	}
}
