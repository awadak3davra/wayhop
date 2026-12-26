package server

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
)

// testBrowser keeps cookies the way a browser does: by path, and Secure ones for https only.
type testBrowser struct {
	t       *testing.T
	handler http.Handler
	jar     *cookiejar.Jar
	base    *url.URL
	csrf    string
	agent   string
}

func newTestBrowser(t *testing.T, handler http.Handler, scheme string) *testBrowser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &testBrowser{t: t, handler: handler, jar: jar, base: &url.URL{Scheme: scheme, Host: "localhost:8088", Path: "/"},
		agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36"}
}

func (b *testBrowser) request(method, path, body string) *http.Request {
	u := b.base.JoinPath(path)
	r := httptest.NewRequest(method, u.String(), strings.NewReader(body))
	r.TLS = nil
	if u.Scheme == "https" {
		r.TLS = &tls.ConnectionState{}
	}
	r.RemoteAddr = "192.0.2.10:4242"
	r.Header.Set("User-Agent", b.agent)
	for _, c := range b.jar.Cookies(u) {
		r.AddCookie(c)
	}
	if b.csrf != "" {
		r.Header.Set(authCSRFHeader, b.csrf)
	}
	return r
}

// send answers r and keeps nothing: a tab whose answer is late, or lost.
func (b *testBrowser) send(r *http.Request) (*httptest.ResponseRecorder, map[string]any) {
	b.t.Helper()
	w := httptest.NewRecorder()
	b.handler.ServeHTTP(w, r)
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return w, body
}

func (b *testBrowser) do(method, path, body string) (int, map[string]any) {
	b.t.Helper()
	r := b.request(method, path, body)
	w, out := b.send(r)
	b.jar.SetCookies(r.URL, w.Result().Cookies())
	return w.Code, out
}

func (b *testBrowser) login(remember bool) {
	b.t.Helper()
	body, _ := json.Marshal(authCredentialRequest{Username: authTestUser, Password: authTestPassword, Remember: remember})
	code, out := b.do(http.MethodPost, "/api/auth/login", string(body))
	if code != http.StatusOK || out["csrf_token"] == "" {
		b.t.Fatalf("login = %d %v", code, out)
	}
	b.csrf = out["csrf_token"].(string)
}

// open is what the page does when it loads: the session it has, else the remembered sign-in.
func (b *testBrowser) open() bool {
	b.t.Helper()
	if _, st := b.do(http.MethodGet, "/api/auth/status", ""); st["authenticated"] == true {
		b.csrf, _ = st["csrf_token"].(string)
		return true
	}
	code, out := b.do(http.MethodPost, "/api/auth/resume", "")
	if code != http.StatusOK {
		b.t.Fatalf("resume = %d %v", code, out)
	}
	b.csrf, _ = out["csrf_token"].(string)
	return out["authenticated"] == true
}

func (b *testBrowser) token() string {
	for _, c := range b.jar.Cookies(b.base.JoinPath(authRememberPath)) {
		if c.Name == authRememberCookie || c.Name == authHostRememberCookie {
			return c.Value
		}
	}
	return ""
}

// rememberTestServer is a panel with a password; restart is a WayHop restart: sessions are gone, the
// file is read again.
func rememberTestServer(t *testing.T) (s *Server, h http.Handler, file string, restart func(), clock *time.Time) {
	t.Helper()
	s, h, cfgPath := authTestServer(t)
	now := time.Unix(1_800_000_000, 0)
	setupAuth(t, h, false, nil) // on the real clock: setup has a window
	s.auth.now = func() time.Time { return now }
	restart = func() {
		s.auth = newAuthManager(s)
		s.auth.now = func() time.Time { return now }
	}
	return s, h, filepath.Join(filepath.Dir(cfgPath), authRememberFile), restart, &now
}

func TestRememberedBrowserOutlivesARestart(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			_, h, file, restart, now := rememberTestServer(t)
			yes, no := newTestBrowser(t, h, scheme), newTestBrowser(t, h, scheme)
			yes.login(true)
			no.login(false)
			token := yes.token()
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if _, secret, _ := strings.Cut(token, "."); secret == "" || strings.Contains(string(raw), secret) {
				t.Fatalf("the file holds the token itself: %s", raw)
			}
			if st, _ := os.Stat(file); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
				t.Fatalf("file mode %v", st.Mode().Perm())
			}

			restart()
			if no.open() {
				t.Fatal("a browser that was not remembered got in without the password")
			}
			if !yes.open() {
				t.Fatal("the remembered browser was asked for the password after a restart")
			}
			if yes.token() == token {
				t.Fatal("the token did not change when it was used")
			}
			// The session is a full one: a change goes through with its CSRF token.
			if code, out := yes.do(http.MethodPost, "/api/auth/signout-others", "{}"); code != http.StatusOK {
				t.Fatalf("a change = %d %v", code, out)
			}

			// Unused for hours it stays signed in (no idle limit), and past twelve hours it renews itself.
			*now = now.Add(11 * time.Hour)
			if _, st := yes.do(http.MethodGet, "/api/auth/status", ""); st["authenticated"] != true {
				t.Fatal("the idle limit ended a remembered browser's session")
			}
			*now = now.Add(2 * time.Hour)
			if !yes.open() {
				t.Fatal("no new session after twelve hours")
			}
			// Thirty days run from the last use.
			*now = now.Add(authRememberFor - time.Hour)
			if !yes.open() {
				t.Fatal("forgotten before thirty days")
			}
			*now = now.Add(authRememberFor + time.Hour)
			if yes.open() {
				t.Fatal("still remembered after thirty days without a visit")
			}
			if yes.token() != "" {
				t.Fatal("the dead cookie was left in the browser")
			}
		})
	}
}

// The cookie's own limits: over plain HTTP it goes to one address only, over HTTPS it is __Host-, and
// neither works for the other.
func TestRememberCookieScope(t *testing.T) {
	_, h, _, restart, _ := rememberTestServer(t)
	plain, secure := newTestBrowser(t, h, "http"), newTestBrowser(t, h, "https")
	for _, b := range []*testBrowser{plain, secure} {
		body, _ := json.Marshal(authCredentialRequest{Username: authTestUser, Password: authTestPassword, Remember: true})
		w, _ := b.send(b.request(http.MethodPost, "/api/auth/login", string(body)))
		var c *http.Cookie
		for _, have := range w.Result().Cookies() {
			if strings.HasSuffix(have.Name, authRememberCookie) {
				c = have
			}
		}
		https := b == secure
		want := http.Cookie{Name: authRememberCookie, Path: authRememberPath}
		if https {
			want = http.Cookie{Name: authHostRememberCookie, Path: "/"}
		}
		if c == nil || c.Name != want.Name || c.Path != want.Path || c.Secure != https || !c.HttpOnly || c.Domain != "" ||
			c.SameSite != http.SameSiteStrictMode || c.MaxAge != int(authRememberFor.Seconds()) {
			t.Fatalf("https=%v cookie %+v", https, c)
		}
		b.jar.SetCookies(b.base, w.Result().Cookies())
	}
	if cs := plain.jar.Cookies(plain.base.JoinPath("/api/state")); len(cs) != 1 || cs[0].Name != authSessionCookie {
		t.Fatalf("over plain HTTP every request carries %v", cs)
	}
	restart()
	r := secure.request(http.MethodPost, authRememberPath, "")
	r.Header.Del("Cookie")
	r.AddCookie(&http.Cookie{Name: authHostRememberCookie, Value: plain.token()})
	if _, out := secure.send(r); out["authenticated"] != false {
		t.Fatal("a token given over plain HTTP opened the HTTPS panel")
	}
	if !plain.open() || !secure.open() {
		t.Fatal("one of the browsers lost its own sign-in")
	}
}

// An answer that never arrived must not cost the password: the old token works until the new one is
// seen. Once it was, the old one means a copy, and both holders are out.
func TestRememberedTokenLostAnswerAndCopy(t *testing.T) {
	_, h, _, restart, now := rememberTestServer(t)
	b := newTestBrowser(t, h, "http")
	b.login(true)
	restart()
	for range authRememberPending + 3 {
		if _, out := b.send(b.request(http.MethodPost, authRememberPath, "")); out["authenticated"] != true {
			t.Fatal("a lost answer cost the browser its sign-in")
		}
		*now = now.Add(time.Hour)
	}
	thief := b.request(http.MethodPost, authRememberPath, "") // the copy, taken here
	*now = now.Add(13 * time.Hour)
	restart()
	if !b.open() {
		t.Fatal("the owner is out before anyone used the copy")
	}
	*now = now.Add(13 * time.Hour)
	if !b.open() { // the owner's new token comes back: the copied one is spent
		t.Fatal("the owner is out")
	}
	*now = now.Add(authRememberGrace + time.Second)
	if _, out := b.send(thief); out["authenticated"] != false {
		t.Fatal("the copy still works")
	}
	if b.open() {
		t.Fatal("the copy was used and the browser is still trusted")
	}
}

// Three tabs wake up together after a restart. All get in, agree on the CSRF token (they share the
// last session's cookie), and none is taken for a thief.
func TestRememberedTabsWakeTogether(t *testing.T) {
	_, h, _, restart, now := rememberTestServer(t)
	b := newTestBrowser(t, h, "http")
	b.login(true)
	restart()
	one, two, late := b.request(http.MethodPost, authRememberPath, ""), b.request(http.MethodPost, authRememberPath, ""), b.request(http.MethodPost, authRememberPath, "")
	w1, a1 := b.send(one)
	w2, a2 := b.send(two)
	b.jar.SetCookies(one.URL, w2.Result().Cookies()) // answers arrive in the other order
	b.jar.SetCookies(one.URL, w1.Result().Cookies())
	if a1["authenticated"] != true || a2["authenticated"] != true || a1["csrf_token"] != a2["csrf_token"] {
		t.Fatalf("tabs: %v %v", a1, a2)
	}
	b.csrf = a2["csrf_token"].(string)
	// A change from the second tab passes the CSRF check (404: nothing to forget, not 403).
	if code, out := b.do(http.MethodDelete, "/api/auth/remembered/AAAAAAAAAAAAAAAA", ""); code != http.StatusNotFound {
		t.Fatalf("a change from the second tab = %d %v", code, out)
	}
	// The new token is seen, then the slowest tab's request with the old one.
	restart()
	if !b.open() {
		t.Fatal("the token the browser kept does not work")
	}
	*now = now.Add(5 * time.Second)
	lateW, a3 := b.send(late)
	if a3["authenticated"] != true {
		t.Fatal("the slowest tab was taken for a thief")
	}
	for _, c := range lateW.Result().Cookies() {
		if c.Name == authRememberCookie {
			t.Fatal("a late tab was given a token that would replace the newer one")
		}
	}
	restart()
	if !b.open() {
		t.Fatal("the browser is out after its late tab")
	}
}

func TestPasswordChangeForgetsRememberedBrowsers(t *testing.T) {
	s, h, _, restart, _ := rememberTestServer(t)
	mine, other := newTestBrowser(t, h, "http"), newTestBrowser(t, h, "http")
	mine.login(true)
	other.login(true)
	code, out := mine.do(http.MethodPost, "/api/auth/password",
		`{"current_password":"`+authTestPassword+`","new_password":"`+authNewPassword+`"}`)
	if code != http.StatusOK {
		t.Fatalf("password change = %d %v", code, out)
	}
	if other.open() {
		t.Fatal("another browser is still in after the password changed")
	}
	restart()
	if !mine.open() {
		t.Fatal("the browser that changed the password is no longer remembered")
	}
	// Changed by hand in config.json: the same.
	record, err := s.auth.hashPassword("yet another long password")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.auth.save(config.Auth{Username: authTestUser, PasswordHash: record}); err != nil {
		t.Fatal(err)
	}
	restart()
	if mine.open() {
		t.Fatal("remembered under a password that is no longer the password")
	}
}

func TestForgetRememberedBrowsers(t *testing.T) {
	_, h, file, restart, _ := rememberTestServer(t)
	mine, phone, guest := newTestBrowser(t, h, "http"), newTestBrowser(t, h, "http"), newTestBrowser(t, h, "http")
	phone.agent = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1"
	mine.login(true)
	phone.login(true)
	guest.login(false)

	list := func() (out []map[string]any) {
		code, body := mine.do(http.MethodGet, "/api/auth/remembered", "")
		if code != http.StatusOK || strings.Contains(mustJSON(t, body), "cur") && strings.Contains(mustJSON(t, body), "cred") {
			t.Fatalf("list = %d %v", code, body)
		}
		for _, b := range body["browsers"].([]any) {
			out = append(out, b.(map[string]any))
		}
		return out
	}
	got := list()
	if len(got) != 2 {
		t.Fatalf("list %v", got)
	}
	phoneID := ""
	for _, b := range got {
		if b["label"] == "Safari, iPhone" {
			phoneID = b["id"].(string)
		} else if b["label"] != "Chrome, Windows" || b["current"] != true || b["ip"] != "192.0.2.10" {
			t.Fatalf("own entry %v", b)
		}
	}
	if code, _ := mine.do(http.MethodDelete, "/api/auth/remembered/"+phoneID, ""); code != http.StatusOK {
		t.Fatalf("forget = %d", code)
	}
	if code, _ := phone.do(http.MethodGet, "/api/profile", ""); code != http.StatusUnauthorized {
		t.Fatalf("the forgotten browser's session still works: %d", code)
	}
	if phone.open() || len(list()) != 1 {
		t.Fatal("the browser was not forgotten")
	}
	if code, _ := mine.do(http.MethodDelete, "/api/auth/remembered/"+phoneID, ""); code != http.StatusNotFound {
		t.Fatalf("forgetting it twice = %d", code)
	}

	phone.login(true)
	// A copy of the caller's own sign-in, the case the button is for: it dies with the rest.
	copied := newTestBrowser(t, h, "http")
	for _, c := range mine.jar.Cookies(mine.base.JoinPath(authRememberPath)) {
		copied.jar.SetCookies(copied.base.JoinPath(authRememberPath), []*http.Cookie{c})
	}
	code, out := mine.do(http.MethodPost, "/api/auth/signout-others", "{}")
	if code != http.StatusOK || out["csrf_token"] == "" {
		t.Fatalf("sign out others = %d %v", code, out)
	}
	mine.csrf = out["csrf_token"].(string)
	if phone.open() || guest.open() || copied.open() {
		t.Fatal("somebody else is still signed in")
	}
	if code, _ := mine.do(http.MethodPost, "/api/auth/signout-others", "{}"); code != http.StatusOK {
		t.Fatal("the caller cannot go on with the new CSRF token")
	}
	restart()
	if !mine.open() {
		t.Fatal("the caller is no longer remembered")
	}

	// Signing out is the end of the remembering, across a restart too, and the last one takes the file.
	if code, _ := mine.do(http.MethodPost, "/api/auth/logout", "{}"); code != http.StatusOK || mine.token() != "" {
		t.Fatalf("logout = %d, cookie %q", code, mine.token())
	}
	restart()
	if mine.open() {
		t.Fatal("signed out and still remembered")
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("the empty list was left on disk: %v", err)
	}
}

// Signing out when the session has already run out: the logout is refused, and the page's second
// call (DELETE /api/auth/resume) still forgets the remembered sign-in.
func TestSignOutWithoutASession(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			_, h, _, restart, _ := rememberTestServer(t)
			b := newTestBrowser(t, h, scheme)
			b.login(true)
			keep := b.token()
			restart()
			if code, _ := b.do(http.MethodPost, "/api/auth/logout", "{}"); code != http.StatusUnauthorized {
				t.Fatalf("logout without a session = %d", code)
			}
			stale := newTestBrowser(t, h, scheme) // a stale copy cannot sign the owner out
			r := stale.request(http.MethodDelete, authRememberPath, "")
			r.AddCookie(&http.Cookie{Name: rememberCookieName(r), Value: strings.SplitN(keep, ".", 2)[0] + ".bogus"})
			if _, out := stale.send(r); out["forgotten"] != float64(0) {
				t.Fatalf("a wrong token forgot the browser: %v", out)
			}
			if code, out := b.do(http.MethodDelete, authRememberPath, ""); code != http.StatusOK || out["forgotten"] != float64(1) || b.token() != "" {
				t.Fatalf("forget this browser = %d %v, cookie %q", code, out, b.token())
			}
			if b.open() {
				t.Fatal("still signed in after signing out")
			}
			b.login(false)
			// Clear-Site-Data takes the cookies of the whole registered domain, not of this host.
			w, _ := b.send(b.request(http.MethodPost, "/api/auth/logout", "{}"))
			if got := w.Header().Get("Clear-Site-Data"); got != "" {
				t.Fatalf("Clear-Site-Data %q over %s", got, scheme)
			}
		})
	}
}

// Signing out over HTTPS ends what the plain page of the same address held too, by name.
func TestSignOutOverHTTPSEndsThePlainPagesSignIn(t *testing.T) {
	s, h, _, _, _ := rememberTestServer(t)
	plain := newTestBrowser(t, h, "http")
	plain.login(true)
	secure := newTestBrowser(t, h, "https")
	secure.jar = plain.jar // one browser: the same cookies
	secure.login(true)
	secure.do(http.MethodPost, "/api/auth/logout", "{}")
	if code, out := secure.do(http.MethodDelete, authRememberPath, ""); code != http.StatusOK {
		t.Fatalf("forget = %d %v", code, out)
	}
	for _, u := range []string{"http://localhost:8088/", "https://localhost:8088/", "http://localhost:8088" + authRememberPath, "https://localhost:8088" + authRememberPath} {
		at, _ := url.Parse(u)
		if left := plain.jar.Cookies(at); len(left) != 0 {
			t.Errorf("%s still holds %d cookies", u, len(left))
		}
	}
	if left := s.auth.remember.browsers(credentialMark(s.auth.credentials())); len(left) != 0 {
		t.Fatalf("still remembered: %+v", left)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRememberStoreLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), authRememberFile)
	now := time.Unix(1_800_000_000, 0)
	m := newAuthManager(nil)
	open := func() *rememberStore {
		return newRememberStore(func() string { return path }, func() time.Time { return now }, m.randomToken)
	}
	st := open()
	first, firstToken, err := st.issue("cred", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	for range authRememberMax {
		now = now.Add(time.Minute)
		if _, _, err := st.issue("cred", "", "", false); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(st.browsers("cred")); n != authRememberMax || st.has(first) {
		t.Fatalf("%d kept, the longest unused kept: %v", n, st.has(first))
	}
	if _, _, ok, _ := st.resume(firstToken, "cred", "", false); ok {
		t.Fatal("the dropped one still works")
	}
	for _, bad := range []string{"", ".", "x", strings.Repeat("A", 16) + ".", strings.Repeat("A", 16) + ".x", "../../etc/passwd.x", firstToken + strings.Repeat("A", 200)} {
		if _, _, ok, copied := st.resume(bad, "cred", "", false); ok || copied {
			t.Fatalf("%q: ok %v copied %v", bad, ok, copied)
		}
	}

	// A router without a clock chip starts in the past: nobody is locked out, and nothing moves back.
	id, token, _ := st.issue("cred", "", "", false)
	used := now
	now = time.Unix(946_684_800, 0)
	st = open()
	_, token, ok, _ := st.resume(token, "cred", "", false)
	if !ok {
		t.Fatal("refused while the clock was not set yet")
	}
	now = used.Add(time.Hour)
	if _, _, ok, _ := st.resume(token, "cred", "", false); !ok || !st.has(id) {
		t.Fatal("expired by the time before the clock was set")
	}

	// A damaged file costs the password once, not the panel.
	for _, body := range []string{"{", `{"version":9}`, strings.Repeat(" ", authRememberMaxBytes+1), `{"version":1,"browsers":[{"id":"../x","cur":"y"}]}`} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if n := len(open().browsers("cred")); n != 0 {
			t.Fatalf("%.20q gave %d browsers", body, n)
		}
	}
}

func TestBrowserLabelHasOnlyKnownWords(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 Chrome/143.0 Mobile Safari/537.36":       "Chrome, Android",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/19 Safari/605": "Safari, macOS",
		"Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0":                     "Firefox, Linux",
		"Mozilla/5.0 (Windows NT 10.0) Chrome/143.0 Safari/537.36 Edg/143.0":                         "Edge, Windows",
		"curl/8.0 <script>": "",
		"":                  "",
	} {
		if got := browserLabel(ua); got != want {
			t.Errorf("%q: %q, want %q", ua, got, want)
		}
	}
}

// A router without a clock chip stands in 1970 until NTP answers, and a wrong time server can put it
// years ahead. Neither may decide how long a browser stays remembered.
func TestRememberedBrowserAndAWrongClock(t *testing.T) {
	path := filepath.Join(t.TempDir(), authRememberFile)
	now := time.Unix(60, 0)
	m := newAuthManager(nil)
	open := func() *rememberStore {
		return newRememberStore(func() string { return path }, func() time.Time { return now }, m.randomToken)
	}
	real := time.Unix(1_800_000_000, 0)

	// Remembered in 1970; NTP answers; the daemon restarts before the browser comes back.
	st := open()
	id, token, err := st.issue("cred", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	now = real
	st = open()
	if n := len(st.browsers("cred")); n != 1 {
		t.Fatalf("%d browsers after the clock was set, want the one remembered before", n)
	}
	// Dated once, from now: it runs out authRememberFor later, also over another restart.
	now = real.Add(authRememberFor - time.Hour)
	st = open()
	if _, _, ok, _ := st.resume(token, "cred", "", false); !ok || !st.has(id) {
		t.Fatal("a browser remembered before the clock was set is forgotten")
	}
	now = now.Add(authRememberFor + time.Hour)
	if n := len(open().browsers("cred")); n != 0 {
		t.Fatal("it never runs out")
	}

	// Remembered while the clock stood ten years ahead; the clock is put right.
	now = real.AddDate(10, 0, 0)
	st = open()
	_, token, err = st.issue("cred", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	// Just started and behind the record: the clock may simply not be set yet, nothing is moved.
	now = real
	st = open()
	if b := st.browsers("cred"); len(b) != 1 || b[0].Used <= now.Unix() {
		t.Fatalf("a clock not yet set redated the record: %+v", b)
	}
	now = now.Add(authRememberSettled + time.Minute)
	if b := st.browsers("cred"); len(b) != 1 || b[0].Expires > now.Add(authRememberFor).Unix() {
		t.Fatalf("still good until %+v", b)
	}
	now = now.Add(authRememberFor + time.Hour)
	if _, _, ok, _ := open().resume(token, "cred", "", false); ok {
		t.Fatal("a token from the wrong year is good for years")
	}
}

// What a crash left of a write goes at the next start, before the first write of this one.
func TestRememberedBrowsersLeaveNoTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, authRememberFile)
	left := path + ".123456.tmp"
	if err := os.WriteFile(left, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := newAuthManager(nil)
	st := newRememberStore(func() string { return path }, time.Now, m.randomToken)
	if _, _, err := st.issue("cred", "", "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Fatalf("the interrupted write is still there: %v", err)
	}
}
