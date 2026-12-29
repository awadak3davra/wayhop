package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"wayhop/internal/config"
)

const (
	authSessionCookie         = "wayhop_session"
	authHostSessionCookie     = "__Host-wayhop_session" // over HTTPS: sessionCookieName
	authCSRFHeader            = "X-WayHop-CSRF"
	authLocalDemoPrincipal    = "local-demo"
	authPasswordlessPrincipal = "no-password"
	authLocalDemoCSRF         = "local-demo"
	authSessionIdle           = 30 * time.Minute
	authSessionAbsolute       = 12 * time.Hour
	authFailureWindow         = 10 * time.Minute
	authLockout               = 5 * time.Minute
	authMaxFailures           = 5
	authGlobalMaxFailures     = 20
	authGlobalDelay           = 2 * time.Second
	authIPv6KeyBits           = 64
	authKnownMax              = 256 // sources remembered as known
	authSetupWindow           = 30 * time.Minute
	authTokenBytes            = 32
	authSaltBytes             = 16
	authHashBytes             = 32
	authArgonMemoryKiB        = 16 * 1024
	authArgonIterations       = 2
	authArgonParallelism      = 1
	authPasswordMinChars      = 12 // characters: six Cyrillic letters are twelve bytes
	authPasswordMaxBytes      = 256
	authCredentialMaxBytes    = 8 << 10
)

const (
	AuthCodeSetupRequired     = "AUTH_SETUP_REQUIRED"
	AuthCodeAlreadyConfigured = "AUTH_ALREADY_CONFIGURED"
	AuthCodeRequired          = "AUTH_REQUIRED"
	AuthCodeCSRFRequired      = "AUTH_CSRF_REQUIRED"
	AuthCodeInvalidCredential = "AUTH_INVALID_CREDENTIALS"
	AuthCodeRateLimited       = "AUTH_RATE_LIMITED"
	AuthCodeInvalidRequest    = "AUTH_INVALID_REQUEST"
	AuthCodeUnavailable       = "AUTH_UNAVAILABLE"
	// AuthCodeSetupWindowClosed: first-run setup was asked for after its window (setupWindowOpen).
	AuthCodeSetupWindowClosed = "AUTH_SETUP_WINDOW_CLOSED"
	// AuthCodeTokenScope: an API token reached a route its scope does not cover.
	AuthCodeTokenScope = "AUTH_TOKEN_SCOPE"
)

var authUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type authRouteClass string

const (
	authRoutePublic authRouteClass = "public"
	// authRouteProtected: a session, or an API token with the write scope.
	authRouteProtected authRouteClass = "protected"
	// authRouteRead: also a read-scope token. Only routes whose answers carry no key, password,
	// link or hash belong here (TestReadTokenSeesNoSecret walks them all).
	authRouteRead authRouteClass = "read"
	// authRouteSession: a signed-in session only: the account and its tokens.
	authRouteSession authRouteClass = "session"
)

type authSession struct {
	Principal string
	CSRF      string
	CreatedAt time.Time
	LastSeen  time.Time
	// Remember is the remembered browser (authremember.go) the session belongs to, "" for none.
	Remember string
}

type authFailure struct {
	Count       int
	WindowStart time.Time
	LockedUntil time.Time
}

type authManager struct {
	mu      sync.Mutex
	loginMu sync.Mutex
	now     func() time.Time
	random  io.Reader

	credentials func() config.Auth
	save        func(config.Auth) error
	sessions    map[[sha256.Size]byte]authSession
	failures    map[string]authFailure // keyed by authFailureKey
	// known is the sources (authFailureKey) a right password or a remembered browser came from since
	// this start: they do not wait behind other people's failures (admit). waiting is the sources with
	// an attempt in that wait, and turn is held by the one whose authGlobalDelay runs. An IPv6 source is
	// known as its /64 and as its address (failureKeyLocked).
	known   map[string]bool
	waiting map[string]bool
	turn    chan struct{}
	// global counts failed password checks from every source in one window (see throttle).
	global    authFailure
	lastSweep time.Time
	// tokenUsed is when each API token (by id) last let a request in, since this start; under mu.
	tokenUsed map[string]time.Time
	pause     func(context.Context, time.Duration) error
	// started is when this daemon began serving; first-run setup is answered for authSetupWindow
	// after it. In production it comes from time.Now and so carries Go's monotonic reading: a router
	// without an RTC that boots in 2000 and is set by NTP a minute later neither closes the window
	// early nor reopens it.
	started time.Time
	// remember is the browsers that get a session without the password.
	remember *rememberStore
}

type authPrincipalContextKey struct{}

func newAuthManager(s *Server) *authManager {
	manager := &authManager{
		now: time.Now, random: rand.Reader, pause: sleepContext,
		sessions: make(map[[sha256.Size]byte]authSession),
		failures: make(map[string]authFailure),
		known:    make(map[string]bool),
		waiting:  make(map[string]bool),
		turn:     make(chan struct{}, 1),
	}
	manager.started = manager.now()
	manager.remember = newRememberStore(s.rememberPath, func() time.Time { return manager.now() }, manager.randomToken)
	if s != nil {
		manager.credentials = s.authCredentials
		manager.save = s.saveAuthCredentials
	}
	return manager
}

func (s *Server) authCredentials() config.Auth {
	if s == nil {
		return config.Auth{}
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.cfg.Auth
}

func (s *Server) saveAuthCredentials(auth config.Auth) error {
	if s == nil || s.cfg == nil {
		return errors.New("auth config unavailable")
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	previous := s.cfg.Auth
	s.cfg.Auth = auth
	if err := s.cfg.Save(); err != nil {
		s.cfg.Auth = previous
		return err
	}
	return nil
}

func (manager *authManager) configured() bool {
	if manager == nil || manager.credentials == nil {
		return false
	}
	auth := manager.credentials()
	return auth.Username != "" && auth.PasswordHash != "" && auth.PasswordHash != config.RedactedMark
}

// passwordless reports the state where the operator was asked for a password and said no. It is
// deliberately NOT the same test as "no password stored": an unanswered first run must keep blocking
// on setup, because a panel holding every tunnel's private key must not open itself just because
// nobody has answered yet. A stored password always wins — Disabled is ignored while one exists, so
// a stale flag in a hand-edited config cannot turn authentication off under a configured panel.
func (manager *authManager) passwordless() bool {
	if manager == nil || manager.credentials == nil {
		return false
	}
	if manager.configured() {
		return false
	}
	return manager.credentials().Disabled
}

func (s *Server) route(
	mux *http.ServeMux,
	class authRouteClass,
	pattern string,
	handler http.HandlerFunc,
) {
	if mux == nil || handler == nil {
		panic("invalid route registration")
	}
	switch class {
	case authRoutePublic:
		mux.HandleFunc(pattern, handler)
	case authRouteProtected, authRouteRead, authRouteSession:
		mux.HandleFunc(pattern, s.requireAuth(class, handler))
	default:
		panic("unclassified route: " + pattern)
	}
	s.routes = append(s.routes, routeInfo{Pattern: pattern, Class: class})
}

// requireSession is requireAuth for the account's own actions: a session, never a token.
func (s *Server) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(authRouteSession, next)
}

// SetDevNoAuth disables the panel's authentication for development.
//
// It exists so the API can be driven while the product is being built, and it is deliberately
// awkward to enable by accident: only the --dev-no-auth process flag reaches it, nothing in
// config.json does, so it cannot survive a restart that did not ask for it. The daemon announces it
// on every start. This is a scaffold, not a feature — the panel binds all interfaces, so a router
// left running with it is an unauthenticated control plane on the LAN.
func (s *Server) SetDevNoAuth(enabled bool) {
	if s != nil {
		s.devNoAuth = enabled
	}
}

// openWithoutPassword reports a panel that lets a request in with no credential: no password is stored,
// or --dev-no-auth.
func (s *Server) openWithoutPassword() bool { return s.devNoAuth || !s.auth.configured() }

// authBypass is the single question both the middleware and the status endpoint ask, so the two can
// never disagree about whether this request is authenticated.
func (s *Server) authBypass(r *http.Request) bool {
	return s != nil && (s.devNoAuth || s.localDemoAuthBypass(r))
}

func (s *Server) requireAuth(class authRouteClass, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.authBypass(r) {
			ctx := context.WithValue(r.Context(), authPrincipalContextKey{}, authLocalDemoPrincipal)
			next(w, r.WithContext(ctx))
			return
		}
		// The operator declined a password. Requests pass, and the principal SAYS so rather than
		// borrowing a name that implies someone signed in — it lands in audit lines and in the panel.
		if s != nil && s.auth != nil && s.auth.passwordless() {
			ctx := context.WithValue(r.Context(), authPrincipalContextKey{}, authPasswordlessPrincipal)
			next(w, r.WithContext(ctx))
			return
		}
		if s == nil || s.auth == nil || !s.auth.configured() {
			writeAuthError(w, http.StatusForbidden, AuthCodeSetupRequired, "operator setup is required")
			return
		}
		// A bearer token is the whole credential of its request: the cookie is not read, so a script
		// cannot borrow a browser's session, and no CSRF token is asked, because a browser does not
		// send another site's Authorization header without a CORS answer this panel never gives.
		if raw, present := bearerToken(r); present {
			token, ok := s.auth.tokenFor(raw)
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, AuthCodeRequired, "the API token is not valid")
				return
			}
			if class == authRouteSession || (class == authRouteProtected && token.Scope != apiScopeWrite) {
				writeAuthError(w, http.StatusForbidden, AuthCodeTokenScope, "this API token may not use this route")
				return
			}
			ctx := context.WithValue(r.Context(), authPrincipalContextKey{}, apiTokenPrincipal+token.Name)
			next(w, r.WithContext(ctx))
			return
		}
		session, ok := s.auth.sessionForRequest(r, true)
		if !ok {
			writeAuthError(w, http.StatusUnauthorized, AuthCodeRequired, "authentication is required")
			return
		}
		if requestMutates(r.Method) && !constantTextEqual(r.Header.Get(authCSRFHeader), session.CSRF) {
			writeAuthError(w, http.StatusForbidden, AuthCodeCSRFRequired, "a valid session CSRF token is required")
			return
		}
		ctx := context.WithValue(r.Context(), authPrincipalContextKey{}, session.Principal)
		next(w, r.WithContext(ctx))
	}
}

// stillAllowed is requireAuth's question asked again, for a protected request that stays open. It moves
// no idle limit: an open stream is not someone using the panel.
func (s *Server) stillAllowed(r *http.Request) bool {
	if s.authBypass(r) || s.auth == nil || s.auth.passwordless() {
		return true
	}
	if raw, present := bearerToken(r); present {
		token, ok := s.auth.tokenFor(raw)
		return ok && token.Scope == apiScopeWrite
	}
	_, ok := s.auth.sessionForRequest(r, false)
	return ok
}

// localDemoAuthBypass keeps the isolated browser/fault harness usable without shipping a password.
// It is impossible on a LAN listener: Demo must be explicit and both the configured bind address
// and request peer must be loopback. Host and same-origin guards remain active around this handler.
func (s *Server) localDemoAuthBypass(r *http.Request) bool {
	if s == nil || r == nil {
		return false
	}
	cfg := s.config()
	if !cfg.Demo {
		return false
	}
	bindHost, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil || bindHost == "" {
		return false
	}
	bindIP := net.ParseIP(strings.Trim(bindHost, "[]"))
	return bindIP != nil && bindIP.IsLoopback() && fromRouterItself(r)
}

// setupWindowOpen reports whether this request may answer first-run setup: choose the password, or
// choose to run without one. That answer decides who controls the router and comes from a request
// nobody has authenticated, so it is not left open for as long as nobody gives it — a router upgraded
// from a build without accounts, or restored from a redacted export, can sit unconfigured for months
// while routing works. It is accepted for authSetupWindow after the daemon starts, which is when the
// person who just installed or rebooted the router opens the panel, and at any time from a loopback
// peer: an SSH tunnel, which already proves access to the router. Restarting WayHop reopens it, and
// whoever can restart it already controls the router.
//
// --dev-no-auth and the loopback demo are left as they were: nothing is protected there.
func (s *Server) setupWindowOpen(r *http.Request) bool {
	if s == nil || s.auth == nil {
		return false
	}
	if s.authBypass(r) {
		return true
	}
	if fromRouterItself(r) {
		return true // a proxy on the router (KeenDNS) connects from loopback too: proxyhdr.go
	}
	return s.auth.now().Sub(s.auth.started) < authSetupWindow
}

func requestMutates(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func (manager *authManager) sessionForRequest(r *http.Request, touch bool) (authSession, bool) {
	if manager == nil || r == nil {
		return authSession{}, false
	}
	cookie, err := r.Cookie(sessionCookieName(r))
	if err != nil || cookie.Value == "" {
		return authSession{}, false
	}
	digest := sha256.Sum256([]byte(cookie.Value))
	now := manager.now()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	session, ok := manager.sessions[digest]
	if !ok {
		return authSession{}, false
	}
	if session.over(now) {
		delete(manager.sessions, digest)
		return authSession{}, false
	}
	if touch {
		session.LastSeen = now
		manager.sessions[digest] = session
	}
	return session, true
}

// over reports whether the session has run out. The idle limit is not asked of a remembered browser: it
// would get the next session without the password anyway, so the limit would protect nothing and only
// write the browser's record more often.
func (session authSession) over(now time.Time) bool {
	return now.Sub(session.CreatedAt) >= authSessionAbsolute ||
		session.Remember == "" && now.Sub(session.LastSeen) >= authSessionIdle
}

func (manager *authManager) newSession(w http.ResponseWriter, r *http.Request, principal string) (authSession, error) {
	return manager.newSessionFor(w, r, principal, "")
}

// newSessionFor is newSession for a remembered browser (its record's id; "" for none).
func (manager *authManager) newSessionFor(w http.ResponseWriter, r *http.Request, principal, remember string) (authSession, error) {
	if manager == nil || w == nil || r == nil || principal == "" {
		return authSession{}, errors.New("session unavailable")
	}
	manager.revokeRequestSession(r)
	token, err := manager.randomToken()
	if err != nil {
		return authSession{}, err
	}
	var csrf string
	if remember != "" {
		csrf, err = manager.remember.csrfFor(remember)
	} else {
		csrf, err = manager.randomToken()
	}
	if err != nil {
		return authSession{}, err
	}
	now := manager.now()
	session := authSession{Principal: principal, CSRF: csrf, CreatedAt: now, LastSeen: now, Remember: remember}
	digest := sha256.Sum256([]byte(token))
	manager.mu.Lock()
	// Sessions that ran out with nobody asking for them again go here: nothing else sweeps them.
	for key, old := range manager.sessions {
		if old.over(now) {
			delete(manager.sessions, key)
		}
	}
	manager.sessions[digest] = session
	manager.mu.Unlock()
	// Forgotten in Settings between its token and this line: the forgetting has to win.
	if remember != "" && !manager.remember.has(remember) {
		manager.revokeRemembered(remember)
		return authSession{}, errors.New("this browser was forgotten")
	}
	setCookie(w, r, sessionCookieName(r), token, "/", int(authSessionAbsolute.Seconds()))
	return session, nil
}

func (manager *authManager) randomToken() (string, error) {
	raw := make([]byte, authTokenBytes)
	if _, err := io.ReadFull(manager.random, raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// revokeAllSessions drops every live session. Used when the credential itself changes: a session
// minted under the old password must not outlive it, wherever it is held.
func (manager *authManager) revokeAllSessions() {
	if manager == nil {
		return
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	manager.sessions = map[[sha256.Size]byte]authSession{}
}

// revokeRemembered ends the sessions of the remembered browsers ids.
func (manager *authManager) revokeRemembered(ids ...string) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	for key, session := range manager.sessions {
		if session.Remember != "" && slices.Contains(ids, session.Remember) {
			delete(manager.sessions, key)
		}
	}
}

func (manager *authManager) revokeRequestSession(r *http.Request) {
	if manager == nil || r == nil {
		return
	}
	// Both names, whatever the scheme: a sign-in over HTTPS ends the session the plain page held too
	// (revoking reads nothing into the request, so it needs none of sessionCookieName's care).
	for _, name := range []string{authSessionCookie, authHostSessionCookie} {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
			digest := sha256.Sum256([]byte(cookie.Value))
			manager.mu.Lock()
			delete(manager.sessions, digest)
			manager.mu.Unlock()
		}
	}
}

// sessionCookieName is the cookie a session lives in. Over HTTPS it is the __Host- one: a browser
// accepts that name only from a secure page, for this exact host, with Path=/ and no Domain. The
// panel's port answers plain HTTP too (splitlisten.go), and cookies are scoped by host, not by scheme,
// so without the prefix a page served over plain HTTP under the same name (one an attacker on the LAN
// rewrote in transit, say) could plant a session cookie the HTTPS page would then read. Over HTTPS
// only the __Host- cookie is read, never the plain one.
func sessionCookieName(r *http.Request) string {
	if requestHTTPS(r) {
		return authHostSessionCookie
	}
	return authSessionCookie
}

// setCookie is the only place that writes a cookie: no script reads it, no other site sends it, and one
// given over HTTPS never travels without. Over plain HTTP, how a panel at home starts out, the
// browser would drop a cookie marked so and nobody could sign in. A maxAge below 0 takes the cookie away.
func setCookie(w http.ResponseWriter, r *http.Request, name, value, path string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: requestHTTPS(r)})
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	setCookie(w, r, sessionCookieName(r), "", "/", -1)
}

// clearPlainCookie takes away, over HTTPS, a cookie the plain page of this host left (cookies are
// scoped by host, not by scheme). It was Clear-Site-Data: "cookies", which browsers apply to the whole
// registered domain: signing out of a panel at router.example.com signed the owner out of everything
// else under example.com.
func clearPlainCookie(w http.ResponseWriter, r *http.Request, name, path string) {
	setCookie(w, r, name, "", path, -1)
}

func (manager *authManager) hashPassword(password string) (string, error) {
	salt := make([]byte, authSaltBytes)
	if _, err := io.ReadFull(manager.random, salt); err != nil {
		return "", err
	}
	return encodePasswordRecord(password, salt), nil
}

func encodePasswordRecord(password string, salt []byte) string {
	digest := argon2.IDKey([]byte(password), salt, authArgonIterations, authArgonMemoryKiB,
		authArgonParallelism, authHashBytes)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version,
		authArgonMemoryKiB, authArgonIterations, authArgonParallelism,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(digest))
}

func verifyPasswordRecord(password, record string) bool {
	parts := strings.Split(record, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var memory uint32
	var iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil ||
		memory < 8*1024 || memory > 64*1024 || iterations < 1 || iterations > 4 ||
		parallelism < 1 || parallelism > 4 ||
		parts[3] != fmt.Sprintf("m=%d,t=%d,p=%d", memory, iterations, parallelism) {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) != authSaltBytes {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) != authHashBytes {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

var (
	dummyPasswordOnce sync.Once
	dummyPasswordHash string
)

func dummyPasswordRecord() string {
	dummyPasswordOnce.Do(func() {
		dummyPasswordHash = encodePasswordRecord("not-a-real-password", []byte("wayhop-dummy-v1!"))
	})
	return dummyPasswordHash
}

func constantTextEqual(left, right string) bool {
	leftHash := sha256.Sum256([]byte(left))
	rightHash := sha256.Sum256([]byte(right))
	return subtle.ConstantTimeCompare(leftHash[:], rightHash[:]) == 1
}

// typedPassword is a password as it was meant. No stored one begins or ends with a space
// (validNewCredential), and a phone's keyboard adds one after a suggestion, a copied line its line break:
// refused as they were typed, five tries locked the owner out.
func typedPassword(typed string) string { return strings.TrimSpace(typed) }

// sameUsername reports whether typed is the stored name but for letter case and the spaces around it: a
// phone starts a field with a capital letter. The name is no secret; the password decides.
func sameUsername(typed, stored string) bool {
	return constantTextEqual(strings.ToLower(strings.TrimSpace(typed)), strings.ToLower(stored))
}

// authClientIP is the client a sign-in attempt counts against: the peer, or with TrustProxyHeaders
// the client a proxy on this router named (forwardedClient). The global failure budget still bounds
// whatever a proxy that does not write X-Forwarded-For lets a visitor put there.
func (s *Server) authClientIP(r *http.Request) string {
	if s != nil && s.config().TrustProxyHeaders {
		if client := forwardedClient(r); client != "" {
			return client
		}
	}
	return authClientIP(r)
}

func authClientIP(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if ip := net.ParseIP(r.RemoteAddr); ip != nil {
		return ip.String()
	}
	return "unknown"
}

// authFailureKey is the bucket a failed attempt counts against. An IPv4 source is its address. An
// IPv6 source is its /64: a host is handed a whole /64 and picks addresses in it freely, so counting
// per address would let it reset its own lockout by changing the last 64 bits. The cost is that SLAAC
// hosts on one LAN segment share a bucket, so one of them failing locks IPv6 sign-in for the segment
// for authLockout; IPv4 is unaffected.
func authFailureKey(ip string) string {
	// A link-local peer arrives with its zone (fe80::1%br-lan), which ParseIP refuses: each of a host's
	// 2^64 link-local addresses then had a count of its own.
	ip, _, _ = strings.Cut(ip, "%")
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.String()
	}
	mask := net.CIDRMask(authIPv6KeyBits, 8*net.IPv6len)
	return (&net.IPNet{IP: parsed.Mask(mask), Mask: mask}).String()
}

// authSourceAddress is ip as failureKeyLocked knows it: one spelling, without a link-local zone.
func authSourceAddress(ip string) string {
	ip, _, _ = strings.Cut(ip, "%")
	if parsed := net.ParseIP(ip); parsed != nil {
		return parsed.String()
	}
	return ip
}

// failureKeyLocked is the bucket ip's failures count in: authFailureKey, except for an address its
// owner has signed in from since this start, which has one of its own. A LAN is one /64, so a device
// that kept guessing kept everyone's IPv6 sign-in locked, the owner's included. It gives a guesser
// nothing: only the right password makes an address known.
func (manager *authManager) failureKeyLocked(ip string) string {
	if address := authSourceAddress(ip); manager.known[address] {
		return address
	}
	return authFailureKey(ip)
}

// admit is asked before a password is checked: by login, password change and a new API token. On 0 the
// caller holds loginMu and checks the password; otherwise it refuses and names the wait.
//
// A source that failed authMaxFailures times in a window is refused. Past authGlobalMaxFailures
// failures from all sources together in a window, an attempt first waits its turn, one authGlobalDelay
// after another: the per-source count is reset by a host that changes its address, and the turns cap
// guesses router-wide however many addresses they come from. The operator is slowed with everyone
// else rather than shut out, because a global lockout would let any LAN host keep the operator out.
//
// The turns were taken under loginMu by every attempt sent, so a host with a few dozen addresses and
// a few hundred connections had the operator wait behind all of them, many minutes, for as long as
// it went on. A source now has one attempt in the wait, and a known one (its owner gave the right
// password from there) does not wait: authMaxFailures alone bounds it.
func (manager *authManager) admit(ctx context.Context, ip string) time.Duration {
	for waited := false; ; waited = true {
		manager.loginMu.Lock()
		wait := manager.lockedFor(ip)
		if wait == 0 && (waited || !manager.mustWait(ip)) {
			return 0
		}
		manager.loginMu.Unlock()
		if wait == 0 && !manager.waitTurn(ctx, ip) {
			wait = authGlobalDelay
		}
		if wait > 0 {
			return wait
		}
	}
}

// waitTurn waits until the attempts before this one have had their authGlobalDelay, and then its own.
// It reports false for a source that waits already and for a client that went away.
func (manager *authManager) waitTurn(ctx context.Context, ip string) bool {
	key := authFailureKey(ip)
	manager.mu.Lock()
	busy := manager.waiting[key]
	manager.waiting[key] = true
	manager.mu.Unlock()
	if busy {
		return false
	}
	defer func() {
		manager.mu.Lock()
		delete(manager.waiting, key)
		manager.mu.Unlock()
	}()
	select {
	case manager.turn <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	defer func() { <-manager.turn }()
	return manager.pause(ctx, authGlobalDelay) == nil
}

func (manager *authManager) mustWait(ip string) bool {
	return manager.overGlobalBudget() && !manager.isKnown(ip)
}

func (manager *authManager) isKnown(ip string) bool {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return manager.known[authFailureKey(ip)]
}

// noteKnown remembers a source its owner signed in from.
func (manager *authManager) noteKnown(ip string) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	manager.noteKnownLocked(ip)
}

func (manager *authManager) noteKnownLocked(ip string) {
	if len(manager.known) >= authKnownMax {
		clear(manager.known)
	}
	manager.known[authFailureKey(ip)], manager.known[authSourceAddress(ip)] = true, true
}

func (manager *authManager) overGlobalBudget() bool {
	now := manager.now()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return manager.global.Count >= authGlobalMaxFailures && now.Sub(manager.global.WindowStart) <= authFailureWindow
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// lockedFor is how long ip's source stays refused, 0 when it is not.
func (manager *authManager) lockedFor(ip string) time.Duration {
	now := manager.now()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	key := manager.failureKeyLocked(ip)
	manager.sweepLocked(now)
	failure := manager.failures[key]
	if failure.LockedUntil.After(now) {
		return failure.LockedUntil.Sub(now)
	}
	if !failure.LockedUntil.IsZero() || now.Sub(failure.WindowStart) > authFailureWindow {
		delete(manager.failures, key)
	}
	return 0
}

func (manager *authManager) recordLogin(ip string, success bool) {
	now := manager.now()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	key := manager.failureKeyLocked(ip)
	manager.sweepLocked(now)
	if success {
		delete(manager.failures, key)
		manager.noteKnownLocked(ip)
		return
	}
	if manager.global.WindowStart.IsZero() || now.Sub(manager.global.WindowStart) > authFailureWindow {
		manager.global = authFailure{WindowStart: now}
	}
	manager.global.Count++
	failure := manager.failures[key]
	if failure.WindowStart.IsZero() || now.Sub(failure.WindowStart) > authFailureWindow {
		failure = authFailure{WindowStart: now}
	}
	failure.Count++
	if failure.Count >= authMaxFailures {
		failure.LockedUntil = now.Add(authLockout)
	}
	manager.failures[key] = failure
}

// sweepLocked forgets sources whose window and lockout have both run out; without it every source
// that ever failed stays in memory for the life of the daemon. It runs at most once per window, from
// the two paths that already hold mu, so there is no timer goroutine to own and stop.
func (manager *authManager) sweepLocked(now time.Time) {
	if now.Sub(manager.lastSweep) < authFailureWindow && !manager.lastSweep.After(now) {
		return
	}
	manager.lastSweep = now
	for key, failure := range manager.failures {
		if !failure.LockedUntil.After(now) && now.Sub(failure.WindowStart) > authFailureWindow {
			delete(manager.failures, key)
		}
	}
}

type authCredentialRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// Skip is the setup form's "run without a password" answer. Only handleAuthSetup reads it; login
	// ignores it, and the decoder rejects unknown fields, so it cannot be smuggled anywhere else.
	Skip bool `json:"skip,omitempty"`
	// Remember asks the router to remember this browser (authremember.go).
	Remember bool `json:"remember,omitempty"`
}

// bufferAuthBody reads the request's body into memory, up to the size a credential may have, before
// a handler takes loginMu. The handlers decoded the body while holding that lock, and a body may
// take two minutes to arrive (limitBody): a client that sent half a login and stopped kept every
// other login, the setup and the password change waiting for as long as it held the connection,
// which shut the operator out without a single guess at the password. A body that broke off is
// decoded as far as it came and fails as it did before.
func bufferAuthBody(r *http.Request) {
	if r == nil || r.Body == nil {
		return
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, authCredentialMaxBytes+1))
	r.Body = io.NopCloser(bytes.NewReader(b))
}

func decodeAuthCredential(r *http.Request) (authCredentialRequest, error) {
	if r == nil || r.Body == nil {
		return authCredentialRequest{}, errors.New("missing body")
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, authCredentialMaxBytes+1))
	decoder.DisallowUnknownFields()
	var request authCredentialRequest
	if err := decoder.Decode(&request); err != nil {
		return authCredentialRequest{}, err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return authCredentialRequest{}, errors.New("trailing JSON")
	}
	return request, nil
}

func validNewCredential(request authCredentialRequest) bool {
	return authUsernamePattern.MatchString(request.Username) &&
		utf8.RuneCountInString(request.Password) >= authPasswordMinChars && len(request.Password) <= authPasswordMaxBytes &&
		strings.TrimSpace(request.Password) == request.Password &&
		!strings.ContainsAny(request.Password, "\x00\r\n")
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.authBypass(r) {
		// configured/authenticated stay true so the panel opens, which is the point of the bypass —
		// but "bypass" says WHY, because the panel offers account controls that cannot work here:
		// there is no stored credential to change, and handleAuthPassword would refuse. A card that
		// offered a password form on a --dev-no-auth process would be advertising a dead control.
		writeJSON(w, http.StatusOK, map[string]any{
			"configured": true, "authenticated": true, "bypass": true,
			"principal": authLocalDemoPrincipal, "csrf_token": authLocalDemoCSRF,
		})
		return
	}
	configured := s != nil && s.auth != nil && s.auth.configured()
	// passwordless is reported separately from configured, because the panel has to tell three states
	// apart: nobody has set up yet (show the setup form), a password exists (show the login form), and
	// the operator declined one (show the panel — and say, in Settings, that it is open).
	passwordless := s != nil && s.auth != nil && s.auth.passwordless()
	response := map[string]any{"configured": configured, "authenticated": passwordless, "passwordless": passwordless}
	if passwordless {
		response["principal"] = authPasswordlessPrincipal
	}
	// Whether THIS request could answer setup, so a panel opened after the window shows how to reopen
	// it instead of a form whose answer the router is going to refuse.
	if !configured && !passwordless {
		response["setup_window_open"] = s.setupWindowOpen(r)
	}
	if configured {
		if session, ok := s.auth.sessionForRequest(r, true); ok {
			response["authenticated"] = true
			response["principal"] = session.Principal
			response["csrf_token"] = session.CSRF
		}
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s == nil || s.auth == nil || s.auth.save == nil {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "authentication is unavailable")
		return
	}
	bufferAuthBody(r)
	s.auth.loginMu.Lock()
	defer s.auth.loginMu.Unlock()
	if s.auth.configured() {
		writeAuthError(w, http.StatusForbidden, AuthCodeAlreadyConfigured, "operator credentials are already configured")
		return
	}
	// "No password" is already on record, so the question was answered. Leaving that state is an
	// authenticated action and is decided the way every protected route decides it (requireSession),
	// not by the setup window: that is why Settings → Account can set a password long after the window
	// has closed. Answering "no password" again is refused.
	if s.auth.passwordless() {
		authorized := false
		s.requireSession(func(http.ResponseWriter, *http.Request) { authorized = true })(w, r)
		if !authorized {
			return // requireSession has already written the refusal
		}
		request, err := decodeAuthCredential(r)
		if err == nil && request.Skip {
			writeAuthError(w, http.StatusForbidden, AuthCodeAlreadyConfigured, "running without a password is already the recorded choice")
			return
		}
		s.completeAuthSetup(w, r, request, err)
		return
	}
	if !s.setupWindowOpen(r) {
		writeAuthError(w, http.StatusForbidden, AuthCodeSetupWindowClosed,
			"setup is accepted only in the first 30 minutes after WayHop starts; restart WayHop or reboot the router, then open the panel")
		return
	}
	request, err := decodeAuthCredential(r)
	// "skip": the operator was asked and declined. Recorded as a decision (config.Auth.Disabled) so it
	// survives a restart and can be read back and shown; it is NOT the same as leaving setup unfinished,
	// which keeps blocking. Reachable only while no password exists and the setup window is open — this
	// handler already refused above otherwise.
	if err == nil && request.Skip && s.config().TrustProxyHeaders {
		// The way in through KeenDNS outlives a removed account (config.json edited by hand).
		writeAuthError(w, http.StatusBadRequest, AuthCodeInvalidRequest, "this panel can be opened from the internet through a proxy on this router (KeenDNS), so it needs a password")
		return
	}
	if err == nil && request.Skip {
		if saveErr := s.auth.save(config.Auth{Disabled: true, Tokens: s.auth.credentials().Tokens}); saveErr != nil {
			writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "the choice could not be persisted: "+saveCause(saveErr))
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"configured": false, "authenticated": true, "passwordless": true,
			"principal": authPasswordlessPrincipal,
		})
		return
	}
	s.completeAuthSetup(w, r, request, err)
}

// saveCause is why the configuration was not stored ("read-only file system"), without the file it was:
// the panel words a full disk and a read-only one apart, and setup is answered before anyone signed in.
func saveCause(err error) string {
	for next := errors.Unwrap(err); next != nil; next = errors.Unwrap(err) {
		err = next
	}
	return err.Error()
}

// completeAuthSetup stores the first credential and signs the caller in. handleAuthSetup has already
// decided that this request may set it, and holds loginMu.
func (s *Server) completeAuthSetup(w http.ResponseWriter, r *http.Request, request authCredentialRequest, err error) {
	if err != nil || !validNewCredential(request) {
		writeAuthError(w, http.StatusBadRequest, AuthCodeInvalidRequest, "username or password does not meet the setup policy")
		return
	}
	record, err := s.auth.hashPassword(request.Password)
	if err != nil || !verifyPasswordRecord(request.Password, record) {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "authentication is unavailable")
		return
	}
	if err := s.auth.save(config.Auth{Username: request.Username, PasswordHash: record, Tokens: s.auth.credentials().Tokens}); err != nil {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "credentials could not be persisted: "+saveCause(err))
		return
	}
	session, err := s.signIn(w, r, request.Username, request.Remember)
	if err != nil {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "session could not be created")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"configured": true, "authenticated": true,
		"principal": session.Principal, "csrf_token": session.CSRF,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s == nil || s.auth == nil {
		writeAuthError(w, http.StatusUnauthorized, AuthCodeInvalidCredential, "invalid credentials")
		return
	}
	bufferAuthBody(r)
	ip := s.authClientIP(r)
	if wait := s.auth.admit(r.Context(), ip); wait > 0 {
		writeRateLimited(w, wait)
		return
	}
	defer s.auth.loginMu.Unlock()
	request, decodeErr := decodeAuthCredential(r)
	credentials := s.auth.credentials()
	record := credentials.PasswordHash
	if record == "" || record == config.RedactedMark {
		record = dummyPasswordRecord()
	}
	passwordOK := verifyPasswordRecord(typedPassword(request.Password), record)
	usernameOK := sameUsername(request.Username, credentials.Username)
	success := decodeErr == nil && passwordOK && usernameOK && s.auth.configured()
	s.auth.recordLogin(ip, success)
	if !success {
		writeAuthError(w, http.StatusUnauthorized, AuthCodeInvalidCredential, "invalid credentials")
		return
	}
	session, err := s.signIn(w, r, credentials.Username, request.Remember)
	if err != nil {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "session could not be created")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true, "principal": session.Principal, "csrf_token": session.CSRF,
	})
}

// authPasswordChangeRequest changes the operator's password, and optionally the username with it.
//
// The current password is required even though the caller already holds a session: a session is a
// bearer token, and one that leaked must not be a lever for taking the account over. It is also why
// the failure path counts toward the SAME per-IP lockout the login uses — otherwise this endpoint
// becomes an oracle for guessing the current password from inside a stolen tab.
type authPasswordChangeRequest struct {
	Username        string `json:"username,omitempty"`
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// handleAuthPassword changes the stored credential. POST /api/auth/password (protected).
//
// Until now the only way to change it was editing config.json over SSH: handleAuthSetup refuses once
// credentials exist (AUTH_ALREADY_CONFIGURED) and nothing else wrote the field. A panel that can be
// logged into but whose password cannot be rotated is a panel whose password never changes after the
// day it is chosen.
//
// Every session dies here, including this one, and a fresh session is issued to the caller. Two
// reasons, both load-bearing: a credential change must not leave a session minted under the old
// password alive somewhere else (that is what "change the password" means to the operator who
// suspects someone else is in), and rotating the caller's own token is the standard answer to
// session fixation. The operator keeps working in the tab they are in; everyone else is out.
func (s *Server) handleAuthPassword(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s == nil || s.auth == nil || s.auth.save == nil {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "authentication is unavailable")
		return
	}
	bufferAuthBody(r)
	if !s.auth.configured() {
		writeAuthError(w, http.StatusForbidden, AuthCodeSetupRequired, "no operator credentials are configured yet")
		return
	}
	ip := s.authClientIP(r)
	if wait := s.auth.admit(r.Context(), ip); wait > 0 {
		writeRateLimited(w, wait)
		return
	}
	defer s.auth.loginMu.Unlock()
	var request authPasswordChangeRequest
	decoder := json.NewDecoder(io.LimitReader(r.Body, authCredentialMaxBytes+1))
	decoder.DisallowUnknownFields()
	decodeErr := decoder.Decode(&request)
	if decodeErr == nil && decoder.Decode(&struct{}{}) != io.EOF {
		decodeErr = errors.New("trailing JSON")
	}
	credentials := s.auth.credentials()
	// An empty username means "keep the one I have"; the panel sends it only when it changes.
	principal := request.Username
	if principal == "" {
		principal = credentials.Username
	}
	// The new credential faces the same policy as first-run setup — length, no surrounding space, no
	// control characters, a username shaped like a username. A weaker rule here would mean the only
	// way to get a weak password onto the router is to change it, which is the wrong way round.
	if decodeErr != nil || !validNewCredential(authCredentialRequest{Username: principal, Password: request.NewPassword}) {
		writeAuthError(w, http.StatusBadRequest, AuthCodeInvalidRequest, "username or password does not meet the policy")
		return
	}
	record := credentials.PasswordHash
	if record == "" || record == config.RedactedMark {
		record = dummyPasswordRecord()
	}
	// Verified against the stored record with the same constant-time comparison the login uses, and
	// the outcome is recorded on the same per-IP counter.
	ok := verifyPasswordRecord(typedPassword(request.CurrentPassword), record) && s.auth.configured()
	s.auth.recordLogin(ip, ok)
	if !ok {
		writeAuthError(w, http.StatusUnauthorized, AuthCodeInvalidCredential, "the current password is not correct")
		return
	}
	next, err := s.auth.hashPassword(request.NewPassword)
	if err != nil || !verifyPasswordRecord(request.NewPassword, next) {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "authentication is unavailable")
		return
	}
	// The API tokens stay: each is listed in Settings and is revoked there, one by one.
	if err := s.auth.save(config.Auth{Username: principal, PasswordHash: next, Tokens: credentials.Tokens}); err != nil {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "credentials could not be persisted: "+saveCause(err))
		return
	}
	// The remembered browsers go with the password too; this one is remembered again if it was.
	current, _ := s.auth.sessionForRequest(r, false)
	s.auth.remember.forget(func(rememberedBrowser) bool { return true })
	s.auth.revokeAllSessions()
	s.telegram().Gate().RevokeCodes()
	session, err := s.signIn(w, r, principal, current.Remember != "")
	if err != nil {
		// The credential IS changed; only the new session failed. Say so rather than reporting a
		// failure that would send the operator to change it again.
		clearSessionCookie(w, r)
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "the password was changed; sign in again")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"configured": true, "authenticated": true,
		"principal": session.Principal, "csrf_token": session.CSRF,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if s != nil && s.auth != nil {
		// Signing out ends the remembering as well: the next visit asks for the password.
		if session, ok := s.auth.sessionForRequest(r, false); ok && session.Remember != "" {
			s.auth.remember.forget(func(b rememberedBrowser) bool { return b.ID == session.Remember })
			s.auth.revokeRemembered(session.Remember)
		}
		s.auth.revokeRequestSession(r)
	}
	setRememberCookie(w, r, "")
	clearSessionCookie(w, r)
	if requestHTTPS(r) { // its remembered sign-in goes in handleForgetThisBrowser, which gets that cookie
		clearPlainCookie(w, r, authSessionCookie, "/")
	}
	writeJSON(w, http.StatusOK, map[string]bool{"authenticated": false})
}

// writeRateLimited refuses an attempt and says how long to wait, for a script and for the sign-in form.
func writeRateLimited(w http.ResponseWriter, wait time.Duration) {
	seconds := int((wait + time.Second - 1) / time.Second)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	writeJSON(w, http.StatusTooManyRequests, map[string]any{"code": AuthCodeRateLimited,
		"error": fmt.Sprintf("too many attempts; try again in %d s", seconds), "retry_after": seconds})
}

func writeAuthError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "error": message})
}
