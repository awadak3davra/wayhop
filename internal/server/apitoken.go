package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"wayhop/internal/config"
)

// API tokens: what a script signs in with instead of a password and a session (PLAN 4.3).
//
// A token is "wht_" and 32 random bytes; the router keeps only its SHA-256 (config.Auth.Tokens) and
// shows the token once, in the answer that made it. Its scope decides which routes it reaches
// (auth.go requireAuth): "read" the authRouteRead routes, "write" every protected one, and neither
// the account's own routes (password, sign-out, the tokens themselves).

const (
	apiTokenPrefix  = "wht_"
	apiScopeRead    = "read"
	apiScopeWrite   = "write"
	apiTokenNameMax = 40

	apiTokenPrincipal = "token:" // before the token's name in authPrincipalContextKey
)

type routeInfo struct {
	Pattern string
	Class   authRouteClass
}

// bearerToken returns the token of an "Authorization: Bearer" header. present is true for a Bearer
// header, even an empty one: a request that sent one is judged by it alone, never by a cookie that
// happened to come along. Any other scheme is not WayHop's: a reverse proxy in front of the panel that
// asks for Basic auth makes the browser send "Authorization: Basic ..." with every request, and that
// request is judged by its session cookie as before tokens existed.
func bearerToken(r *http.Request) (token string, present bool) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	return strings.TrimSpace(rest), true
}

// byAPIToken reports a request requireAuth let in for its token. A user name holds no colon.
func byAPIToken(r *http.Request) bool {
	principal, _ := r.Context().Value(authPrincipalContextKey{}).(string)
	return strings.HasPrefix(principal, apiTokenPrincipal)
}

func apiTokenHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// tokenFor finds the stored token raw is. Every stored hash is compared, in constant time, so the
// answer's timing says nothing about which one came close.
func (manager *authManager) tokenFor(raw string) (config.APIToken, bool) {
	if manager == nil || manager.credentials == nil || !strings.HasPrefix(raw, apiTokenPrefix) {
		return config.APIToken{}, false
	}
	hash := apiTokenHash(raw)
	var found config.APIToken
	ok := false
	for _, t := range manager.credentials().Tokens {
		if constantTextEqual(hash, t.Hash) && t.Hash != config.RedactedMark && !ok {
			found, ok = t, true
		}
	}
	if ok {
		manager.mu.Lock()
		if manager.tokenUsed == nil {
			manager.tokenUsed = map[string]time.Time{}
		}
		manager.tokenUsed[found.ID] = manager.now() // RAM only: a write per request would wear the flash
		manager.mu.Unlock()
	}
	return found, ok
}

type apiTokenView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Scope    string `json:"scope"`
	Created  int64  `json:"created"`
	LastUsed int64  `json:"last_used,omitempty"` // since this start of WayHop
}

func (s *Server) apiTokenViews() []apiTokenView {
	tokens, now := s.auth.credentials().Tokens, s.auth.now()
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	out := make([]apiTokenView, 0, len(tokens))
	for _, t := range tokens {
		v := apiTokenView{ID: t.ID, Name: t.Name, Scope: t.Scope, Created: t.Created}
		if at, ok := s.auth.tokenUsed[t.ID]; ok {
			v.LastUsed = now.Add(-now.Sub(at)).Unix() // not at.Unix(): the clock may have been set since
		}
		out = append(out, v)
	}
	return out
}

// handleTokens: GET /api/tokens (session only).
func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.auth == nil {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "authentication is unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tokens": s.apiTokenViews(), "max": config.MaxAPITokens, "configured": s.auth.configured(),
	})
}

type apiTokenCreateRequest struct {
	Name     string `json:"name"`
	Scope    string `json:"scope"`
	Password string `json:"password"`
}

// handleTokenCreate: POST /api/tokens (session only). The current password is asked for, as for a
// password change: a session that leaked must not be able to leave behind a key that outlives it.
func (s *Server) handleTokenCreate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.auth == nil || s.auth.save == nil {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "authentication is unavailable")
		return
	}
	bufferAuthBody(r)
	if !s.auth.configured() {
		writeAuthError(w, http.StatusForbidden, AuthCodeSetupRequired, "set a panel password first: without one every request is let in and a token means nothing")
		return
	}
	ip := s.authClientIP(r)
	if wait := s.auth.admit(r.Context(), ip); wait > 0 {
		writeRateLimited(w, wait)
		return
	}
	defer s.auth.loginMu.Unlock()
	var req apiTokenCreateRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, authCredentialMaxBytes+1))
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	if err == nil && dec.Decode(&struct{}{}) != io.EOF {
		err = errors.New("trailing JSON")
	}
	req.Name = strings.TrimSpace(req.Name)
	if err != nil || req.Name == "" || utf8.RuneCountInString(req.Name) > apiTokenNameMax ||
		strings.ContainsAny(req.Name, "\x00\r\n\t") || (req.Scope != apiScopeRead && req.Scope != apiScopeWrite) {
		writeAuthError(w, http.StatusBadRequest, AuthCodeInvalidRequest, "a token needs a name of up to 40 characters and the scope read or write")
		return
	}
	creds := s.auth.credentials()
	ok := verifyPasswordRecord(typedPassword(req.Password), creds.PasswordHash)
	s.auth.recordLogin(ip, ok)
	if !ok {
		writeAuthError(w, http.StatusUnauthorized, AuthCodeInvalidCredential, "the current password is not correct")
		return
	}
	if len(creds.Tokens) >= config.MaxAPITokens {
		writeAuthError(w, http.StatusConflict, AuthCodeInvalidRequest, "there are 20 tokens already; delete one first")
		return
	}
	secret, err1 := s.auth.randomToken()
	id, err2 := s.auth.randomToken()
	if err1 != nil || err2 != nil {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "authentication is unavailable")
		return
	}
	raw := apiTokenPrefix + secret
	t := config.APIToken{ID: id[:12], Name: req.Name, Scope: req.Scope, Hash: apiTokenHash(raw), Created: s.auth.now().Unix()}
	next := creds
	next.Tokens = append(append([]config.APIToken(nil), creds.Tokens...), t) // copy: snapshots share the old slice
	if err := s.auth.save(next); err != nil {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "the token could not be saved: "+saveCause(err))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"token": raw, "id": t.ID, "name": t.Name, "scope": t.Scope, "created": t.Created,
	})
}

// handleTokenDelete: DELETE /api/tokens/{id} (session only). Takes effect on the next request.
func (s *Server) handleTokenDelete(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.auth == nil || s.auth.save == nil {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "authentication is unavailable")
		return
	}
	id := r.PathValue("id")
	s.auth.loginMu.Lock()
	defer s.auth.loginMu.Unlock()
	creds := s.auth.credentials()
	kept := make([]config.APIToken, 0, len(creds.Tokens))
	for _, t := range creds.Tokens {
		if t.ID != id {
			kept = append(kept, t)
		}
	}
	if len(kept) == len(creds.Tokens) {
		writeAuthError(w, http.StatusNotFound, AuthCodeInvalidRequest, "no such token")
		return
	}
	if len(kept) == 0 {
		kept = nil
	}
	creds.Tokens = kept
	if err := s.auth.save(creds); err != nil {
		writeAuthError(w, http.StatusServiceUnavailable, AuthCodeUnavailable, "the change could not be saved: "+saveCause(err))
		return
	}
	s.auth.mu.Lock()
	delete(s.auth.tokenUsed, id)
	s.auth.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"tokens": s.apiTokenViews()})
}

type routeView struct {
	Method string `json:"method,omitempty"`
	Path   string `json:"path"`
	Access string `json:"access"` // read | write | session
}

// handleRoutes: GET /api/routes, the API description, made from the route table itself so it
// cannot fall behind it. Public routes and the catch-alls are left out.
func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	out := make([]routeView, 0, len(s.routes))
	for _, ri := range s.routes {
		if ri.Class == authRoutePublic {
			continue
		}
		method, path, ok := strings.Cut(ri.Pattern, " ")
		if !ok {
			method, path = "", ri.Pattern
		}
		access := "write"
		switch ri.Class {
		case authRouteRead:
			access = "read"
		case authRouteSession:
			access = "session"
		}
		out = append(out, routeView{Method: method, Path: path, Access: access})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	writeJSON(w, http.StatusOK, map[string]any{"routes": out})
}
