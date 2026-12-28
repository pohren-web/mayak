package api

// Two-factor sign-in (SPEC M1.7): the second step of the login, the user's
// own setup/enable/disable, and the superadmin's reset.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"mayak/internal/auth"
	"mayak/internal/config"

	"github.com/go-webauthn/webauthn/webauthn"
	"rsc.io/qr"
)

// challenges: a password was right; the second factor is due within 5
// minutes and 5 tries.
type challenges struct {
	mu sync.Mutex
	m  map[string]*challenge
}

type challenge struct {
	userID   int64
	username string
	cookie   bool
	expires  time.Time
	tries    int
	rpID     string                // the host the passkey options were made for
	passkey  *webauthn.SessionData // set by POST /api/auth/login/2fa/passkey
}

func (c *challenges) issue(userID int64, username string, cookie bool) string {
	b := make([]byte, 24)
	rand.Read(b)
	token := "mkc_" + base64.RawURLEncoding.EncodeToString(b)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]*challenge{}
	}
	now := time.Now()
	for k, v := range c.m {
		if now.After(v.expires) {
			delete(c.m, k)
		}
	}
	c.m[token] = &challenge{userID: userID, username: username, cookie: cookie, expires: now.Add(5 * time.Minute)}
	return token
}

func (c *challenges) get(token string) *challenge {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := c.m[token]
	if ch == nil || time.Now().After(ch.expires) {
		delete(c.m, token)
		return nil
	}
	return ch
}

func (c *challenges) setPasskey(token, rpID string, session *webauthn.SessionData) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ch := c.m[token]; ch != nil {
		ch.rpID, ch.passkey = rpID, session
	}
}

func (c *challenges) failed(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ch := c.m[token]; ch != nil {
		if ch.tries++; ch.tries >= 5 {
			delete(c.m, token)
		}
	}
}

func (c *challenges) done(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, token)
}

// loginSecondFactor: {challenge, code} — a code from the app or a backup
// code — or {challenge, passkey} — the answer to the options of
// POST /api/auth/login/2fa/passkey (SPEC M1.8).
func (s *Server) loginSecondFactor(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Challenge string          `json:"challenge"`
		Code      string          `json:"code"`
		Passkey   json.RawMessage `json:"passkey"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	ch := s.challenges.get(body.Challenge)
	if ch == nil {
		writeError(w, http.StatusUnauthorized, "sign in again: the code was not entered in time")
		return
	}
	ip := clientIP(r)
	device := s.knownDevice(r, ch.username)
	leave, blocked, wait := s.Auth.Throttle.Enter(ch.username, ip, device)
	defer leave()
	if blocked {
		if wait > time.Second { // not just the codes being checked right now
			s.challenges.done(body.Challenge)
		}
		writeError(w, http.StatusTooManyRequests, "too many failed sign-ins; try again later")
		return
	}
	if len(body.Passkey) > 0 && body.Code != "" {
		writeError(w, http.StatusBadRequest, "a code or a passkey, not both")
		return
	}
	backupsBefore := s.Auth.BackupCodesLeft(r.Context(), ch.userID)
	how := "2FA"
	if len(body.Passkey) > 0 {
		how = "password + passkey"
		ok, answered := s.checkPasskeyStep(w, r, ch, body.Passkey)
		s.challenges.setPasskey(body.Challenge, "", nil) // each try asks for new options
		if answered {
			s.challenges.done(body.Challenge)
			return
		}
		if !ok {
			s.Auth.Throttle.FailFrom(ch.username, ip, device)
			s.challenges.failed(body.Challenge)
			s.Store.Log(r.Context(), nil, "login-failed", ch.username, "second factor: passkey not accepted")
			s.signInFailed(ip, ch.username, true)
			writeError(w, http.StatusUnauthorized, "passkey not accepted")
			return
		}
	} else if err := s.Auth.CheckSecondFactor(r.Context(), ch.userID, body.Code); err != nil {
		if !errors.Is(err, auth.ErrBadCode) {
			s.internal(w, err)
			return
		}
		s.Auth.Throttle.FailFrom(ch.username, ip, device) // guessing codes counts like guessing passwords
		s.challenges.failed(body.Challenge)
		s.Store.Log(r.Context(), nil, "login-failed", ch.username, "second factor: wrong or used code")
		s.signInFailed(ip, ch.username, true)
		writeError(w, http.StatusUnauthorized, "wrong or used code")
		return
	}
	s.challenges.done(body.Challenge)
	s.Auth.Throttle.SuccessFrom(ch.username, device)
	u, err := s.Auth.UserByID(r.Context(), ch.userID)
	if err != nil {
		s.internal(w, err)
		return
	}
	if left := s.Auth.BackupCodesLeft(r.Context(), ch.userID); left < backupsBefore {
		how = "2FA backup code, " + strconv.Itoa(left) + " left"
	}
	s.finishLogin(w, r, u, ch.cookie, how)
}

func (s *Server) twoFactorStatus(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) {
		return
	}
	on, err := s.Auth.HasTOTP(r.Context(), u.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": on, "backupCodesLeft": s.Auth.BackupCodesLeft(r.Context(), u.ID)})
}

// twoFactorSetup: POST /api/auth/2fa/setup {password} - a new secret, with the
// QR code the authenticator app scans. The password is asked as for a passkey:
// a second factor set up by somebody else at an open session locks the owner
// out (security check 2026-12-24, S1).
func (s *Server) twoFactorSetup(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) {
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if on, err := s.Auth.HasTOTP(r.Context(), u.ID); err != nil {
		s.internal(w, err)
		return
	} else if on {
		writeError(w, http.StatusConflict, "two-factor sign-in is already on; turn it off first to set up a new app")
		return
	}
	if !s.confirmPassword(w, r, u, body.Password) {
		return
	}
	s.confirmed(r, u)
	setup, err := s.Auth.SetupTOTP(r.Context(), u, config.AppName)
	if err != nil {
		s.internal(w, err)
		return
	}
	code, err := qr.Encode(setup.URI, qr.M)
	if err != nil {
		s.internal(w, err)
		return
	}
	code.Scale = 6
	writeJSON(w, http.StatusOK, map[string]any{"secret": setup.Secret, "uri": setup.URI,
		"qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())})
}

// freshSession: after 2FA changes every session of the user ended; the
// browser that made the change gets a new one (like a password change).
func (s *Server) freshSession(w http.ResponseWriter, r *http.Request, u *auth.User, out map[string]any) {
	s.Hub.Drop(0, u.ID)
	if _, err := r.Cookie(refreshCookie); err == nil && sameOrigin(r) {
		t, _, err := s.Auth.NewSession(r.Context(), u.ID, clientIP(r), r.UserAgent())
		if err != nil {
			s.internal(w, err)
			return
		}
		s.setRefreshCookie(w, r, t)
		out["accessToken"] = t.Access
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) twoFactorEnable(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) {
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	codes, err := s.Auth.EnableTOTP(r.Context(), u, body.Code)
	if errors.Is(err, auth.ErrBadCode) {
		writeError(w, http.StatusBadRequest, "wrong code: check the time on the phone and try the next one")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "2fa-enable", u.Username, "")
	s.freshSession(w, r, u, map[string]any{"ok": true, "backupCodes": codes})
}

func (s *Server) twoFactorDisable(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) {
		return
	}
	var body struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if !s.confirmPassword(w, r, u, body.Password) {
		return
	}
	if err := s.Auth.CheckSecondFactor(r.Context(), u.ID, body.Code); err != nil {
		s.notConfirmed(w, r, u, err, "wrong or used code") // a wrong code uses the try up as well
		return
	}
	s.confirmed(r, u)
	if err := s.Auth.DisableTOTP(r.Context(), u.ID); err != nil {
		s.internal(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "2fa-disable", u.Username, "")
	s.freshSession(w, r, u, map[string]any{"ok": true})
}

// resetTwoFactor: a superadmin removes someone's second factor (lost phone).
func (s *Server) resetTwoFactor(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.superadmin(w, u) {
		return
	}
	if id == u.ID { // like the own password: not without proving who asks (S2)
		writeError(w, http.StatusConflict, "take your own second factor off under Account security, not here")
		return
	}
	target, ok := s.userByID(w, r, id)
	if !ok {
		return
	}
	if err := s.Auth.ResetSecondFactors(r.Context(), id); err != nil { // TOTP and passkeys (SPEC M1.8)
		s.internal(w, err)
		return
	}
	s.Hub.Drop(0, id)
	s.Store.Log(r.Context(), u, "2fa-reset", target.Username, "sessions ended")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
