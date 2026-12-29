package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/config"
)

// authremember.go is "remember this browser": a sign-in that outlives the session. Sessions live in RAM
// for at most twelve hours, so every restart and every update asked everyone for the password again.
//
// A remembered browser holds a second cookie with a random token, worth one thing only: a new session
// (POST /api/auth/resume). The router keeps a SHA-256 of it in remembered-browsers.json (0600), never
// the token. Rules:
//
//   - The token changes every time it is used. The one before stays good until the new one comes back,
//     because an answer can be lost on the way; after that it is spent, and a spent token means two
//     holders of one sign-in, the owner and a copy, so the browser is forgotten and both must give the
//     password.
//   - It belongs to the password it was given under (Cred). Changing the password by any road, an edit of
//     config.json over SSH included, forgets every browser.
//   - A token given over HTTPS is good over HTTPS only, and the other way round: they are two cookies
//     and two records. Over plain HTTP it can be read on the way like the password itself, so there its
//     cookie is limited to the one address that takes it and does not travel with every request.
//   - It lasts authRememberFor from its last use.
//
// The file is written when a browser is remembered, comes back for a session (about twice a day each) or
// is forgotten, never on a timer.

const (
	authRememberFor         = 30 * 24 * time.Hour
	authRememberMax         = 20 // browsers kept; the longest unused goes first
	authRememberPending     = 8  // tokens sent and not yet seen back, per browser
	authRememberGrace       = time.Minute
	authRememberSettled     = time.Hour // of running: by then NTP has set a clock it can set (redate)
	authRememberMaxBytes    = 64 << 10
	authRememberFile        = "remembered-browsers.json"
	authRememberPath        = "/api/auth/resume"
	authRememberCookie      = "wayhop_remember"
	authHostRememberCookie  = "__Host-wayhop_remember"
	authRememberIDBytes     = 12
	authRememberFileVersion = 1
)

var authRememberIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16}$`)

// rememberedBrowser is one record of remembered-browsers.json.
type rememberedBrowser struct {
	ID      string   `json:"id"`
	Cur     string   `json:"cur"`            // hash of the token last seen
	Next    []string `json:"next,omitempty"` // hashes of tokens sent since and not seen yet
	Cred    string   `json:"cred"`           // the credential it was given under: credentialMark
	HTTPS   bool     `json:"https"`
	Label   string   `json:"label,omitempty"`
	IP      string   `json:"ip,omitempty"`
	Created int64    `json:"created"`
	Used    int64    `json:"used"`
	Expires int64    `json:"expires"`
}

type rememberFile struct {
	Version  int                 `json:"version"`
	Browsers []rememberedBrowser `json:"browsers"`
}

// rememberStore is the records, in RAM and on disk. path "" (tests, no config file) keeps them in RAM.
type rememberStore struct {
	mu    sync.Mutex
	path  func() string
	now   func() time.Time
	token func() (string, error)
	write func(path string, b []byte, mode os.FileMode) error
	// started is when this store was made, with the monotonic reading of time.Now; steady is the time
	// since then by a clock nobody sets (a variable for tests).
	started time.Time
	steady  func() time.Duration
	// ahead is how far the clock had been set since started when it was last looked at (followClock).
	ahead time.Duration
	// dated is the records whose dates come from this run's clock; true: Created too.
	dated  map[string]bool
	loaded bool
	list   []rememberedBrowser
	// behind: the file still names a browser forgotten since, and the next start would let it back in.
	behind bool
	// grace is the tokens spent within authRememberGrace, by record: tabs that woke up together send
	// the same one, and the slowest of them is not a thief.
	grace map[string]map[string]time.Time
	// csrf is one CSRF token per remembered browser, for all its sessions: tabs that woke up together
	// each made a session, share the cookie of the last one, and must agree on the token.
	csrf map[string]string
}

func newRememberStore(path func() string, now func() time.Time, token func() (string, error)) *rememberStore {
	st := &rememberStore{path: path, now: now, token: token, write: writeFileAtomic, started: now(),
		dated: map[string]bool{}, grace: map[string]map[string]time.Time{}, csrf: map[string]string{}}
	st.steady = func() time.Duration { return now().Sub(st.started) }
	return st
}

// credentialMark names a stored password without giving anything about it away: the stored form is a
// salted Argon2id record already, and this is a hash of that.
func credentialMark(auth config.Auth) string {
	sum := sha256.Sum256([]byte("wayhop remembered browser\x00" + auth.PasswordHash))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func rememberHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// load reads the file once; mu is held. A file that cannot be read or parsed costs its owner the
// password once, so it is treated as empty.
func (st *rememberStore) load() {
	if st.loaded {
		return
	}
	st.loaded = true
	p := st.path()
	if p == "" {
		return
	}
	atomicfile.RemoveStale(p) // every write of this file comes after its load
	f, err := os.Open(p)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("remembered browsers: %v; everyone signs in again", err)
		}
		return
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, authRememberMaxBytes+1))
	var file rememberFile
	if err == nil && len(b) > authRememberMaxBytes {
		err = errors.New("the file is too large")
	}
	if err == nil {
		err = json.Unmarshal(b, &file)
	}
	if err != nil || file.Version != authRememberFileVersion {
		log.Printf("remembered browsers: %s could not be read (version %d, %v); everyone signs in again", authRememberFile, file.Version, err)
		return
	}
	for _, b := range file.Browsers {
		if authRememberIDPattern.MatchString(b.ID) && b.Cur != "" && len(st.list) < authRememberMax {
			st.list = append(st.list, b)
		}
	}
}

// save writes the file; mu is held. A failure is logged: what is in RAM works until the next restart.
func (st *rememberStore) save() error {
	p := st.path()
	if p == "" {
		return nil
	}
	var err error
	if len(st.list) == 0 {
		if err = os.Remove(p); errors.Is(err, os.ErrNotExist) {
			err = nil
		} else if err == nil {
			atomicfile.SyncDir(filepath.Dir(p)) // or a power cut brings back a browser just forgotten
		}
	} else {
		var b []byte
		if b, err = json.Marshal(rememberFile{Version: authRememberFileVersion, Browsers: st.list}); err == nil {
			err = st.write(p, b, 0o600)
		}
	}
	if err != nil {
		log.Printf("remembered browsers: not saved (they hold until WayHop restarts): %v", err)
	} else {
		st.behind = false
	}
	return err
}

// saveWithout is save after a browser was forgotten; mu is held. When the list cannot be written (a full
// disk), its file goes: it still names that browser, and the next start would let a lost phone back in.
// The others hold until then, and need the password after it. A disk that turned read-only keeps the
// file: st.behind says so to the panel, and stillOnDisk tries again.
func (st *rememberStore) saveWithout() {
	if st.save() == nil {
		return
	}
	p := st.path()
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("remembered browsers: %v", err)
		st.behind = true
		return
	}
	st.behind = false
	atomicfile.SyncDir(filepath.Dir(p))
}

// stillOnDisk reports whether the next start would let a forgotten browser back in, after one more try
// at the file.
func (st *rememberStore) stillOnDisk() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.behind {
		st.saveWithout()
	}
	return st.behind
}

// live reports whether b is still good under cred. A clock behind b.Used (a router without a clock
// chip, before NTP) never expires it.
func (b rememberedBrowser) live(cred string, now time.Time) bool {
	return b.Cred == cred && now.Unix() < b.Expires
}

func (st *rememberStore) noteDated(id string, created bool) {
	st.dated[id] = st.dated[id] || created
}

// followClock moves the dates this run gave with a clock that was set since: they say how long ago, and that
// did not change. Else a browser remembered by a clock months behind (the firmware's build date, until the
// internet is back) ran out the moment the clock came right. It reports whether any moved; mu is held.
func (st *rememberStore) followClock(now time.Time) bool {
	ahead := now.Round(0).Sub(st.started.Round(0)) - st.steady()
	set := ahead - st.ahead
	if set.Abs() < panelClockStep {
		return false
	}
	st.ahead = ahead
	moved := false
	for i := range st.list {
		b := &st.list[i]
		created, ok := st.dated[b.ID]
		if !ok {
			continue
		}
		if created {
			b.Created += int64(set / time.Second)
		}
		b.Used += int64(set / time.Second)
		b.Expires += int64(set / time.Second)
		moved = true
	}
	return moved
}

// redate puts right the records a wrong clock dated; mu is held. A browser remembered before the router
// had the time (no clock chip: 1970 until NTP answers) ran out the moment the time came. One remembered
// while the clock stood years ahead stayed good for those years, and so did a copy of its token. Both
// are dated from now, once, with one write. A clock that is only behind the records is believed after
// authRememberSettled of running: until NTP answers it may be the firmware's build date, and then the
// records are the ones in the right.
func (st *rememberStore) redate(now time.Time) {
	changed := st.followClock(now)
	if now.Before(throughputClockFloor) {
		return
	}
	settled := now.Sub(st.started) >= authRememberSettled
	for i := range st.list {
		b := &st.list[i]
		if b.Used >= throughputClockFloor.Unix() && (!settled || b.Used <= now.Add(throughputClockSlack).Unix()) {
			continue
		}
		if b.Created < throughputClockFloor.Unix() || b.Created > now.Unix() {
			b.Created = now.Unix()
			st.noteDated(b.ID, true)
		}
		st.noteDated(b.ID, false)
		b.Used, b.Expires = now.Unix(), now.Add(authRememberFor).Unix()
		changed = true
	}
	if changed {
		_ = st.save()
	}
}

// dropRAM forgets what is kept in RAM only about record id; mu is held.
func (st *rememberStore) dropRAM(id string) {
	delete(st.dated, id)
	delete(st.grace, id)
	delete(st.csrf, id)
}

// issue remembers a new browser and returns its record's id and its first token.
func (st *rememberStore) issue(cred, label, ip string, https bool) (id, token string, err error) {
	raw, err := st.token()
	if err != nil {
		return "", "", err
	}
	secret, err := st.token()
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(raw))
	id = base64.RawURLEncoding.EncodeToString(sum[:authRememberIDBytes])
	st.mu.Lock()
	defer st.mu.Unlock()
	st.load()
	now := st.now()
	st.redate(now)
	// Records past their time, or given under another password, go here: nothing else sweeps them.
	st.list = slices.DeleteFunc(st.list, func(b rememberedBrowser) bool {
		if b.live(cred, now) {
			return false
		}
		st.dropRAM(b.ID)
		return true
	})
	for len(st.list) >= authRememberMax {
		oldest := 0
		for i := range st.list {
			if st.list[i].Used < st.list[oldest].Used {
				oldest = i
			}
		}
		st.dropRAM(st.list[oldest].ID)
		st.list = slices.Delete(st.list, oldest, oldest+1)
	}
	st.list = append(st.list, rememberedBrowser{
		ID: id, Cur: rememberHash(secret), Cred: cred, HTTPS: https, Label: label, IP: ip,
		Created: now.Unix(), Used: now.Unix(), Expires: now.Add(authRememberFor).Unix(),
	})
	st.noteDated(id, true)
	_ = st.save()
	return id, id + "." + secret, nil
}

// resume takes a token a browser sent. ok: it is good, for the record id; next is the token that
// replaces it, "" when another tab has just been given one. copied: the record is known and the token is
// not, so there are two holders of one sign-in, and the record is gone.
func (st *rememberStore) resume(token, cred, ip string, https bool) (id, next string, ok, copied bool) {
	id, secret, found := strings.Cut(token, ".")
	if !found || secret == "" || len(secret) > 128 || !authRememberIDPattern.MatchString(id) {
		return "", "", false, false
	}
	fresh, err := st.token()
	if err != nil {
		return "", "", false, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.load()
	now := st.now()
	st.redate(now)
	i := slices.IndexFunc(st.list, func(b rememberedBrowser) bool { return b.ID == id })
	if i < 0 || st.list[i].HTTPS != https {
		return "", "", false, false
	}
	b := &st.list[i]
	drop := func() {
		st.dropRAM(id)
		st.list = slices.Delete(st.list, i, i+1)
	}
	if !b.live(cred, now) {
		drop()
		_ = st.save() // a record that ran out opens nothing, saved or not
		return "", "", false, false
	}
	hash := rememberHash(secret)
	pending := slices.IndexFunc(b.Next, func(h string) bool { return constantTextEqual(h, hash) })
	switch {
	case constantTextEqual(b.Cur, hash):
	case pending >= 0:
		// It came back, so the one before it, and those sent to other tabs at the same time, are spent.
		spent := map[string]time.Time{b.Cur: now.Add(authRememberGrace)}
		for h, until := range st.grace[id] {
			if now.Before(until) {
				spent[h] = until
			}
		}
		for j, h := range b.Next {
			if j != pending {
				spent[h] = now.Add(authRememberGrace)
			}
		}
		st.grace[id] = spent
		b.Cur, b.Next = b.Next[pending], nil
	default:
		if until, late := st.grace[id][hash]; late && now.Before(until) {
			return id, "", true, false
		}
		label := b.Label
		if label == "" {
			label = "a browser"
		}
		log.Printf("remembered browsers: an outdated sign-in of %s (last used from %s) came from %s: it is forgotten, the password is needed again", label, b.IP, ip)
		drop()
		st.saveWithout()
		return id, "", false, true
	}
	b.Next = append(b.Next, rememberHash(fresh))
	if n := len(b.Next); n > authRememberPending {
		b.Next = slices.Clone(b.Next[n-authRememberPending:])
	}
	b.IP = ip
	if now.Unix() >= b.Used { // a clock that is behind moves nothing back
		b.Used, b.Expires = now.Unix(), now.Add(authRememberFor).Unix()
		st.noteDated(id, false)
	}
	_ = st.save()
	return id, id + "." + fresh, true, false
}

// csrfFor is the CSRF token every session of one remembered browser carries in this run.
func (st *rememberStore) csrfFor(id string) (string, error) {
	fresh, err := st.token()
	if err != nil {
		return "", err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if have := st.csrf[id]; have != "" {
		return have, nil
	}
	st.csrf[id] = fresh
	return fresh, nil
}

func (st *rememberStore) has(id string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.load()
	return slices.ContainsFunc(st.list, func(b rememberedBrowser) bool { return b.ID == id })
}

// forgetToken forgets the record token belongs to, when the token is its current one or one sent to it
// and not seen yet, and returns the record's id ("" when nothing was forgotten).
func (st *rememberStore) forgetToken(token string, https bool) string {
	id, secret, found := strings.Cut(token, ".")
	if !found || secret == "" || len(secret) > 128 || !authRememberIDPattern.MatchString(id) {
		return ""
	}
	hash := rememberHash(secret)
	gone := st.forget(func(b rememberedBrowser) bool {
		return b.ID == id && b.HTTPS == https &&
			(constantTextEqual(b.Cur, hash) || slices.ContainsFunc(b.Next, func(h string) bool { return constantTextEqual(h, hash) }))
	})
	if len(gone) == 0 {
		return ""
	}
	return id
}

// forget removes the records drop chooses and returns their ids.
func (st *rememberStore) forget(drop func(rememberedBrowser) bool) []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.load()
	var gone []string
	st.list = slices.DeleteFunc(st.list, func(b rememberedBrowser) bool {
		if !drop(b) {
			return false
		}
		gone = append(gone, b.ID)
		st.dropRAM(b.ID)
		return true
	})
	if len(gone) > 0 {
		st.saveWithout()
	}
	return gone
}

// browsers lists the records that are still good, the last used first.
func (st *rememberStore) browsers(cred string) []rememberedBrowser {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.load()
	now := st.now()
	st.redate(now)
	var out []rememberedBrowser
	for _, b := range st.list {
		if b.live(cred, now) {
			out = append(out, b)
		}
	}
	slices.SortStableFunc(out, func(a, b rememberedBrowser) int { return int(b.Used - a.Used) })
	return out
}

// rememberCookieName and rememberCookiePath: over HTTPS the __Host- name (see sessionCookieName),
// which a browser accepts for the whole host only; over plain HTTP the one address that reads it.
func rememberCookieName(r *http.Request) string {
	if requestHTTPS(r) {
		return authHostRememberCookie
	}
	return authRememberCookie
}

func rememberCookiePath(r *http.Request) string {
	if requestHTTPS(r) {
		return "/"
	}
	return authRememberPath
}

// setRememberCookie gives the browser its token; "" takes the cookie away.
func setRememberCookie(w http.ResponseWriter, r *http.Request, token string) {
	age := int(authRememberFor.Seconds())
	if token == "" {
		age = -1
	}
	setCookie(w, r, rememberCookieName(r), token, rememberCookiePath(r), age)
}

// browserLabel names a browser for the list in Settings from its User-Agent: only words from here, so
// nothing a client sends is ever shown. "" when it says nothing known.
func browserLabel(ua string) string {
	pick := func(pairs [][2]string) string {
		for _, p := range pairs {
			if strings.Contains(ua, p[0]) {
				return p[1]
			}
		}
		return ""
	}
	name := pick([][2]string{{"Edg", "Edge"}, {"OPR/", "Opera"}, {"YaBrowser/", "Yandex Browser"}, {"SamsungBrowser/", "Samsung Internet"},
		{"Firefox/", "Firefox"}, {"FxiOS/", "Firefox"}, {"CriOS/", "Chrome"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"}})
	system := pick([][2]string{{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"}, {"Windows", "Windows"},
		{"CrOS", "ChromeOS"}, {"Mac OS X", "macOS"}, {"Linux", "Linux"}})
	if name == "" || system == "" {
		return name + system
	}
	return name + ", " + system
}

// rememberPath is the file beside config.json, "" without one.
func (s *Server) rememberPath() string {
	if s == nil || s.cfg == nil {
		return ""
	}
	cfg := s.config()
	if cfg.Path() == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(cfg.Path()), authRememberFile)
}

// signIn starts a session for principal and, when remember is asked, remembers the browser. Failing to
// remember does not fail the sign-in: the password was right.
func (s *Server) signIn(w http.ResponseWriter, r *http.Request, principal string, remember bool) (authSession, error) {
	id := ""
	if remember {
		known, token, err := s.auth.remember.issue(credentialMark(s.auth.credentials()), browserLabel(r.UserAgent()), s.authClientIP(r), requestHTTPS(r))
		if err != nil {
			log.Printf("remembered browsers: this one was not remembered: %v", err)
		} else {
			id = known
			setRememberCookie(w, r, token)
		}
	}
	return s.auth.newSessionFor(w, r, principal, id)
}

// handleAuthResume (POST /api/auth/resume, public) turns a remembered browser's token into a session.
// The page asks it before it shows the sign-in form; "no" is an ordinary answer, not an error.
func (s *Server) handleAuthResume(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	no := func() { writeJSON(w, http.StatusOK, map[string]any{"authenticated": false}) }
	if s == nil || s.auth == nil || s.authBypass(r) || !s.auth.configured() {
		no()
		return
	}
	yes := func(session authSession) {
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": true, "principal": session.Principal, "csrf_token": session.CSRF,
		})
	}
	if session, ok := s.auth.sessionForRequest(r, true); ok {
		yes(session)
		return
	}
	cookie, err := r.Cookie(rememberCookieName(r))
	if err != nil || cookie.Value == "" {
		no()
		return
	}
	credentials := s.auth.credentials()
	id, next, ok, copied := s.auth.remember.resume(cookie.Value, credentialMark(credentials), s.authClientIP(r), requestHTTPS(r))
	if !ok {
		if copied {
			s.auth.revokeRemembered(id)
		}
		setRememberCookie(w, r, "")
		no()
		return
	}
	session, err := s.auth.newSessionFor(w, r, credentials.Username, id)
	if err != nil {
		no()
		return
	}
	if next != "" {
		setRememberCookie(w, r, next)
	}
	s.auth.noteKnown(s.authClientIP(r))
	yes(session)
}

// handleRememberedList (GET /api/auth/remembered) lists the remembered browsers for Settings.
func (s *Server) handleRememberedList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	type view struct {
		ID      string `json:"id"`
		Label   string `json:"label,omitempty"`
		IP      string `json:"ip,omitempty"`
		HTTPS   bool   `json:"https"`
		Created int64  `json:"created"`
		Used    int64  `json:"used"`
		Expires int64  `json:"expires"`
		Current bool   `json:"current,omitempty"`
	}
	out, behind := []view{}, false
	if s != nil && s.auth != nil && s.auth.configured() {
		behind = s.auth.remember.stillOnDisk()
		session, _ := s.auth.sessionForRequest(r, false)
		for _, b := range s.auth.remember.browsers(credentialMark(s.auth.credentials())) {
			out = append(out, view{ID: b.ID, Label: b.Label, IP: b.IP, HTTPS: b.HTTPS, Created: b.Created,
				Used: b.Used, Expires: b.Expires, Current: b.ID == session.Remember})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"browsers": out, "unsaved": behind})
}

// handleRememberedForget (DELETE /api/auth/remembered/{id}) forgets one browser and ends its sessions.
func (s *Server) handleRememberedForget(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	gone := s.auth.remember.forget(func(b rememberedBrowser) bool { return b.ID == id })
	if len(gone) == 0 {
		writeErr(w, http.StatusNotFound, "this browser is not remembered any more")
		return
	}
	s.auth.revokeRemembered(gone...)
	writeJSON(w, http.StatusOK, map[string]any{"forgotten": len(gone)})
}

// handleSignOutOthers (POST /api/auth/signout-others) leaves only the caller signed in: every browser
// is forgotten and every session ends, the caller's own too, and the caller gets new ones (remembered
// again if it was). A copy of the caller's own token or cookie, the case the button is for, dies with
// the rest; keeping the caller's record kept the copy working.
func (s *Server) handleSignOutOthers(w http.ResponseWriter, r *http.Request) {
	session, ok := s.auth.sessionForRequest(r, false)
	gone := s.auth.remember.forget(func(rememberedBrowser) bool { return true })
	if !ok { // --dev-no-auth: nobody to keep signed in
		writeJSON(w, http.StatusOK, map[string]any{"forgotten": len(gone)})
		return
	}
	s.auth.revokeAllSessions()
	s.telegram().Gate().RevokeCodes()
	fresh, err := s.signIn(w, r, session.Principal, session.Remember != "")
	if err != nil {
		clearSessionCookie(w, r)
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "everyone was signed out; sign in again")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"forgotten": len(gone), "csrf_token": fresh.CSRF})
}

// handleForgetThisBrowser (DELETE /api/auth/resume, public) forgets the remembered sign-in this browser
// holds. Signing out calls it beside the logout, which needs a live session and so did nothing for a
// browser whose session had just run out: its remember cookie stayed and the reload signed it back in.
// Over plain HTTP the cookie reaches this address only, which is why it lives here. A token that does
// not verify forgets nothing (only the cookie goes), so a stale copy cannot sign the owner out.
func (s *Server) handleForgetThisBrowser(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	n := 0
	forget := func(name string, https bool) {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" && s != nil && s.auth != nil {
			if id := s.auth.remember.forgetToken(cookie.Value, https); id != "" {
				s.auth.revokeRemembered(id)
				n++
			}
		}
	}
	forget(rememberCookieName(r), requestHTTPS(r))
	setRememberCookie(w, r, "")
	if requestHTTPS(r) { // the plain page's too: its cookie comes along, and goes
		forget(authRememberCookie, false)
		clearPlainCookie(w, r, authRememberCookie, authRememberPath)
	}
	writeJSON(w, http.StatusOK, map[string]any{"forgotten": n})
}
