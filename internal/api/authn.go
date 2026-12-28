package api

// Sign-in, sessions and the forced password change (REVIEW SEC-2, SEC-3, SEC-4).
//
// API clients: POST /api/auth/login {username, password} returns
// {accessToken, refreshToken, user}; refresh with {refreshToken}.
// The browser UI: login with {"session": "cookie"} gets {accessToken, user}
// and the refresh token in an HttpOnly, SameSite=Strict cookie scoped to
// /api/auth; it keeps the access token in memory only and refreshes through
// the cookie. The WebSocket takes a one-time ticket, never a token in the URL.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"mayak/internal/auth"
)

const refreshCookie = "mayak_refresh"

type ctxKey int

const sessionKey ctxKey = 1

func sessionFrom(r *http.Request) *auth.Session {
	s, _ := r.Context().Value(sessionKey).(*auth.Session)
	return s
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// sameOrigin: requests that act through the cookie must come from our own
// pages (defence in depth on top of SameSite=Strict).
func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return r.Header.Get("Sec-Fetch-Site") != "cross-site"
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}

func (s *Server) setRefreshCookie(w http.ResponseWriter, r *http.Request, t auth.Tokens) {
	http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: t.Refresh, Path: "/api/auth", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: isHTTPS(r), Expires: t.RefreshExpires,
		MaxAge: int(time.Until(t.RefreshExpires).Seconds())})
}

// deviceCookie marks a browser that signed in as a user before (attack
// review A10, internal/auth/device.go): its sign-ins have a throttle counter
// of their own. Same scope as the refresh cookie; a year, renewed at every
// sign-in.
const deviceCookie = "mayak_device"

// knownDevice: the id of the request's device cookie if it is user's, or "".
func (s *Server) knownDevice(r *http.Request, user string) string {
	c, err := r.Cookie(deviceCookie)
	if err != nil {
		return ""
	}
	return s.Auth.Device(user, c.Value)
}

func (s *Server) setDeviceCookie(w http.ResponseWriter, r *http.Request, user string) {
	v := s.Auth.NewDevice(user)
	if v == "" {
		return
	}
	const year = 365 * 24 * time.Hour
	http.SetCookie(w, &http.Cookie{Name: deviceCookie, Value: v, Path: "/api/auth", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: isHTTPS(r), Expires: time.Now().Add(year), MaxAge: int(year.Seconds())})
}

func clearRefreshCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: "", Path: "/api/auth", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: isHTTPS(r), MaxAge: -1})
}

// gate: what a signed-in person must have done before a handler runs.
type gate int

const (
	gateFull   gate = iota // the password changed, the second factor set up where it is required
	gateSecond             // the password changed: for setting the second factor up
	gateNone               // nothing: who am I, change the password
)

// secondDue (SPEC M1.7, queue 117): the settings want a second factor of this
// person, and there is none.
func (s *Server) secondDue(ctx context.Context, u *auth.User) (bool, error) {
	if u.APIKeyID != 0 || s.Settings == nil {
		return false, nil
	}
	switch s.Settings.Str("auth.require_second") {
	case "all":
	case "admins":
		if u.Role != "admin" && u.Role != "superadmin" {
			return false, nil
		}
	default:
		return false, nil
	}
	has, err := s.hasSecond(ctx, u.ID)
	return !has, err
}

// person: the user a sign-in answers, and whether a second factor is still to
// be set up. An error here is not the end: every request checks it again.
func (s *Server) person(ctx context.Context, u *auth.User) any {
	due, _ := s.secondDue(ctx, u)
	return struct {
		*auth.User
		SecondFactorDue bool `json:"secondFactorDue"`
	}{u, due}
}

// hasSecond: a password alone does not sign this account in.
func (s *Server) hasSecond(ctx context.Context, userID int64) (bool, error) {
	if has, err := s.Auth.HasTOTP(ctx, userID); has || err != nil {
		return has, err
	}
	return s.Auth.HasPasskey(ctx, userID)
}

// signedIn authenticates the access token. Unless gateNone, a user who
// still has to replace the default password gets 403 password_change_required.
//
// Who must have a second factor and has none (setting auth.require_second)
// gets 403 second_factor_required, except from gateSecond and gateNone.
func (s *Server) signedIn(next func(http.ResponseWriter, *http.Request, *auth.User), g gate) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		// API key (SPEC M1.9): X-API-Key, or a Bearer token with the key prefix
		key := r.Header.Get("X-API-Key")
		if key == "" && ok && strings.HasPrefix(token, auth.KeyPrefix) {
			key = token
		}
		if key != "" {
			u, err := s.Auth.AuthenticateKey(r.Context(), key, clientIP(r))
			if errors.Is(err, auth.ErrInvalid) {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if err != nil {
				s.internal(w, err)
				return
			}
			next(w, r, u) // no session: a key is not signed in
			return
		}
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		u, sess, err := s.Auth.Authenticate(r.Context(), token)
		if errors.Is(err, auth.ErrInvalid) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err != nil {
			s.internal(w, err)
			return
		}
		if !s.kioskHere(r, u, sess) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if u.MustChangePassword && g != gateNone {
			writeError(w, http.StatusForbidden, "password_change_required")
			return
		}
		if g == gateFull {
			due, err := s.secondDue(r.Context(), u)
			if err != nil {
				s.internal(w, err)
				return
			}
			if due {
				writeError(w, http.StatusForbidden, "second_factor_required")
				return
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)), u)
	})
}

// kioskHere (SPEC M16.10): a kiosk session holds only from the address it
// signed in from. From another one its tokens were copied off the screen:
// the session ends and says so in the activity log.
func (s *Server) kioskHere(r *http.Request, u *auth.User, sess *auth.Session) bool {
	if sess == nil || !sess.Kiosk || sess.IP == clientIP(r) {
		return true
	}
	s.Auth.RevokeSession(r.Context(), sess.ID)
	s.Hub.Drop(sess.ID, 0)
	s.Store.Log(r.Context(), u, "kiosk-session-ended", u.Username, "used from "+clientIP(r)+", signed in from "+sess.IP)
	return false
}

func (s *Server) authenticated(next func(http.ResponseWriter, *http.Request, *auth.User)) http.Handler {
	return s.signedIn(next, gateFull)
}

// Limits of a sign-in request (attack review A8).
const (
	maxLoginName     = 64
	maxLoginPassword = 256
)

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Session  string `json:"session"` // "cookie" for the browser UI
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.Username == "" || body.Password == "" {
		writeError(w, http.StatusBadRequest, "username and password required")
		return
	}
	// Before throttling and the activity log: neither may hold what a client
	// without an account sends (attack review A8). Longer than any account
	// can have (user names 1-64, passwords at most auth.MaxPassword).
	if utf8.RuneCountInString(body.Username) > maxLoginName {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("username: at most %d characters", maxLoginName))
		return
	}
	if utf8.RuneCountInString(body.Password) > maxLoginPassword {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("password: at most %d characters", maxLoginPassword))
		return
	}
	if body.Session != "" && body.Session != "cookie" {
		writeError(w, http.StatusBadRequest, `session must be "cookie" or absent`)
		return
	}
	ip := clientIP(r)
	device := s.knownDevice(r, body.Username)
	leave, blocked, wait := s.Auth.Throttle.Enter(body.Username, ip, device)
	defer leave()
	if blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		if s.Auth.Throttle.FirstRefusal(body.Username, ip) {
			s.Store.Log(r.Context(), nil, "login-throttled", body.Username, "too many failed sign-ins")
		}
		writeError(w, http.StatusTooManyRequests, "too many failed sign-ins; try again later")
		return
	}
	u, err := s.Auth.CheckPassword(r.Context(), body.Username, body.Password)
	if errors.Is(err, auth.ErrInvalid) {
		s.Auth.Throttle.FailFrom(body.Username, ip, device)
		why := "wrong password" // the reason (queue 32); the address and browser are columns of their own
		if errors.Is(err, auth.ErrNoUser) {
			why = "unknown user"
		}
		s.Store.Log(r.Context(), nil, "login-failed", body.Username, why)
		s.signInFailed(ip, body.Username, !errors.Is(err, auth.ErrNoUser))
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	totp, err := s.Auth.HasTOTP(r.Context(), u.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	passkey, err := s.Auth.HasPasskey(r.Context(), u.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	if totp || passkey {
		// the password was right; the session comes with the second factor
		// (POST /api/auth/login/2fa): a code, or a passkey (SPEC M1.8).
		// Throttling is not reset until then.
		writeJSON(w, http.StatusOK, map[string]any{"twoFactor": true, "totp": totp, "passkey": passkey,
			"challenge": s.challenges.issue(u.ID, u.Username, body.Session == "cookie")})
		return
	}
	s.Auth.Throttle.SuccessFrom(body.Username, device)
	s.finishLogin(w, r, u, body.Session == "cookie", "")
}

// finishLogin opens the session: refresh token in the HttpOnly cookie for
// the browser, in the body for API clients.
func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, u *auth.User, cookie bool, how string) {
	ip := clientIP(r)
	t, _, err := s.Auth.NewSession(r.Context(), u.ID, ip, r.UserAgent())
	if err != nil {
		s.internal(w, err)
		return
	}
	detail := ip
	if how != "" {
		detail += " (" + how + ")"
	}
	s.Store.Log(r.Context(), u, "login", "", detail)
	if cookie {
		s.setRefreshCookie(w, r, t)
		s.setDeviceCookie(w, r, u.Username)
		writeJSON(w, http.StatusOK, map[string]any{"accessToken": t.Access, "expiresIn": expiresIn(t), "user": s.person(r.Context(), u)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accessToken": t.Access, "expiresIn": expiresIn(t), "refreshToken": t.Refresh, "user": s.person(r.Context(), u)})
}

// expiresIn: seconds until the access token expires (API clients refresh before).
func expiresIn(t auth.Tokens) int {
	return int(time.Until(t.AccessExpires).Round(time.Second).Seconds())
}

// refresh rotates the session: body {refreshToken} (API clients) or the
// refresh cookie (browser).
func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RefreshToken string `json:"refreshToken"`
	}
	if r.ContentLength != 0 && !readJSON(w, r, &body) {
		return
	}
	token, cookieMode := body.RefreshToken, false
	if token == "" {
		if c, err := r.Cookie(refreshCookie); err == nil {
			if !sameOrigin(r) {
				writeError(w, http.StatusForbidden, "cross-origin request refused")
				return
			}
			token, cookieMode = c.Value, true
		}
	}
	ip := clientIP(r)
	t, u, sess, err := s.Auth.Refresh(r.Context(), token, cookieMode)
	if (err == nil || errors.Is(err, auth.ErrRefreshRace)) && !s.kioskHere(r, u, sess) {
		err = auth.ErrInvalid
	}
	switch {
	case errors.Is(err, auth.ErrRefreshRace): // another tab rotated first: keep its cookie
		writeJSON(w, http.StatusOK, map[string]any{"accessToken": t.Access, "expiresIn": expiresIn(t), "user": s.person(r.Context(), u)})
		return
	case err != nil && !errors.Is(err, auth.ErrInvalid): // the database, say: the session goes on, ask again (audit D25)
		s.internal(w, err)
		return
	case err != nil:
		if errors.Is(err, auth.ErrReused) {
			s.Hub.Drop(sess.ID, 0)
			s.Store.Log(r.Context(), u, "session-reused", u.Username, "a refresh token was used a second time, from "+ip+": copied, or a restored browser; the session is ended")
		}
		if cookieMode {
			clearRefreshCookie(w, r)
		}
		writeError(w, http.StatusUnauthorized, "invalid refresh token")
		return
	}
	if cookieMode {
		s.setRefreshCookie(w, r, t)
		writeJSON(w, http.StatusOK, map[string]any{"accessToken": t.Access, "expiresIn": expiresIn(t), "user": s.person(r.Context(), u)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accessToken": t.Access, "expiresIn": expiresIn(t), "refreshToken": t.Refresh})
}

// logout ends the session named by the access token or the refresh cookie.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	ended := false
	if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		if u, sess, err := s.Auth.Authenticate(r.Context(), token); err == nil {
			s.Auth.RevokeSession(r.Context(), sess.ID)
			s.Hub.Drop(sess.ID, 0)
			s.Store.Log(r.Context(), u, "logout", "", clientIP(r))
			ended = true
		}
	}
	if c, err := r.Cookie(refreshCookie); err == nil && sameOrigin(r) {
		if !ended {
			if _, u, sess, err := s.Auth.Refresh(r.Context(), c.Value, false); err == nil {
				s.Auth.RevokeSession(r.Context(), sess.ID)
				s.Hub.Drop(sess.ID, 0)
				s.Store.Log(r.Context(), u, "logout", "", clientIP(r))
			}
		}
		clearRefreshCookie(w, r)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var scope any // null = unrestricted; [] = no site at all
	if !u.Unrestricted() {
		scope = u.SiteScope
	}
	totp := false
	if u.APIKeyID == 0 {
		var err error
		if totp, err = s.Auth.HasTOTP(r.Context(), u.ID); err != nil {
			s.internal(w, err)
			return
		}
	}
	due, err := s.secondDue(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	passkey, err := s.Auth.HasPasskey(r.Context(), u.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": u.ID, "username": u.Username, "role": u.Role, "fullName": u.FullName, "siteScope": scope,
		"mustChangePassword": u.MustChangePassword, "apiKey": u.APIKeyID != 0,
		"twoFactor": totp, "passkey": passkey, "secondFactorDue": due,
	})
}

// sessionOnly: things that belong to a signed-in person, not to an API key.
func sessionOnly(w http.ResponseWriter, u *auth.User) bool {
	if u.APIKeyID != 0 {
		writeError(w, http.StatusForbidden, "not available with an API key")
		return false
	}
	return true
}

// changePassword signs the user out everywhere (SPEC M1.5). The browser that
// asked (it carries the refresh cookie) gets a fresh session right away.
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) {
		return
	}
	var body struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if !s.confirmTry(w, r, u) {
		return
	}
	err := s.Auth.ChangePassword(r.Context(), u, body.CurrentPassword, body.NewPassword)
	if errors.Is(err, auth.ErrInvalid) {
		s.notConfirmed(w, r, u, err, "current password incorrect")
		return
	}
	s.confirmed(r, u) // the current password was right, whatever the new one is
	var pe *auth.PolicyError
	switch {
	case errors.As(err, &pe):
		writeError(w, http.StatusBadRequest, pe.Msg)
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "password-change", "", clientIP(r))
	s.Hub.Drop(0, u.ID) // every session of the user was revoked
	if _, err := r.Cookie(refreshCookie); err == nil && sameOrigin(r) {
		t, _, err := s.Auth.NewSession(r.Context(), u.ID, clientIP(r), r.UserAgent())
		if err != nil {
			s.internal(w, err)
			return
		}
		s.setRefreshCookie(w, r, t)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accessToken": t.Access})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- WebSocket tickets --------------------------------------------------------------

type ticket struct {
	sessionID int64
	userID    int64
	expires   time.Time
}

type tickets struct {
	mu sync.Mutex
	m  map[string]ticket
}

func (t *tickets) issue(sessionID, userID int64) string {
	b := make([]byte, 24)
	rand.Read(b)
	id := base64.RawURLEncoding.EncodeToString(b)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]ticket{}
	}
	now := time.Now()
	for k, v := range t.m {
		if now.After(v.expires) {
			delete(t.m, k)
		}
	}
	t.m[id] = ticket{sessionID, userID, now.Add(30 * time.Second)}
	return id
}

// take redeems a ticket once.
func (t *tickets) take(id string) (ticket, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tk, ok := t.m[id]
	delete(t.m, id)
	if !ok || time.Now().After(tk.expires) {
		return ticket{}, false
	}
	return tk, true
}

func (s *Server) wsTicket(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ticket": s.tickets.issue(sessionFrom(r).ID, u.ID), "expiresIn": 30})
}
