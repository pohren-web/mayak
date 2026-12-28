package api

// Passkeys (WebAuthn, SPEC M1.8, queue 23): the account owner adds and
// removes them (Security page, after the password); a sign-in uses one
// instead of the password (with the authenticator's PIN or fingerprint) or
// as the second step after it. The checks of the signatures, the origin and
// the host are go-webauthn's; Mayak keeps the public keys (internal/auth).
//
// A passkey belongs to the host name it was made at. Browsers allow them
// only on HTTPS or on localhost, and never on an IP address: the relying
// party is the name the browser used, which the host check (A9) already
// accepted. Behind a reverse proxy listed in TRUSTED_PROXIES, its
// X-Forwarded-Proto and -Host say the scheme and the name (proxy.go).

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"mayak/internal/auth"
	"mayak/internal/config"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// ceremonies: a passkey prompt the browser is showing, 5 minutes to answer.
// Each account and, for a sign-in, each address has perOwner of them: one more
// takes the place of its own oldest, so nobody uses up the prompts of others
// (security check 2026-12-24, S6). Sign-ins need no account: maxLogins at once.
type ceremonies struct {
	mu sync.Mutex
	m  map[string]*ceremony
	n  int // prompts issued so far
}

type ceremony struct {
	kind    string // "register" | "confirm" | "login"
	owner   string // whose limit it counts for
	userID  int64  // 0: a sign-in without a name
	name    string // of the new passkey
	rpID    string
	cookie  bool
	session webauthn.SessionData
	expires time.Time
	n       int // in the order they were issued: the clock may give several the same time
}

const (
	maxLogins = 5000
	perOwner  = 50 // an office behind one address signs in through this many at once
)

var errBusy = errors.New("too many passkey prompts open; try again in a minute")

func (c *ceremonies) issue(x *ceremony) (string, error) {
	b := make([]byte, 24)
	rand.Read(b)
	token := "mkp_" + base64.RawURLEncoding.EncodeToString(b)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]*ceremony{}
	}
	now := time.Now()
	for k, v := range c.m {
		if now.After(v.expires) {
			delete(c.m, k)
		}
	}
	own, logins, oldest := 0, 0, ""
	for k, v := range c.m {
		if v.kind == "login" {
			logins++
		}
		if v.owner == x.owner {
			own++
			if oldest == "" || v.n < c.m[oldest].n {
				oldest = k
			}
		}
	}
	if own >= perOwner {
		delete(c.m, oldest)
	} else if x.kind == "login" && logins >= maxLogins {
		return "", errBusy
	}
	c.n++
	x.expires, x.n = now.Add(5*time.Minute), c.n
	c.m[token] = x
	return token, nil
}

func accountPrompts(u *auth.User) string { return "user " + strconv.FormatInt(u.ID, 10) }

// take: a ceremony is answered once, right or wrong.
func (c *ceremonies) take(token, kind string) *ceremony {
	c.mu.Lock()
	defer c.mu.Unlock()
	x := c.m[token]
	delete(c.m, token)
	if x == nil || x.kind != kind || time.Now().After(x.expires) {
		return nil
	}
	return x
}

// relyingParty: Mayak as WebAuthn sees it at the address of this request,
// or why passkeys cannot work there.
func relyingParty(r *http.Request) (*webauthn.WebAuthn, string, string) {
	host := r.Host
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	name = strings.ToLower(strings.TrimSuffix(strings.Trim(name, "[]"), "."))
	if name == "" || net.ParseIP(name) != nil {
		return nil, "", "passkeys need a host name, not an address: open Mayak by its name over HTTPS, or as http://localhost on this computer"
	}
	local := name == "localhost" || strings.HasSuffix(name, ".localhost")
	if !isHTTPS(r) && !local {
		return nil, "", "passkeys need HTTPS (or http://localhost on this computer)"
	}
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          name,
		RPDisplayName: config.AppName,
		RPOrigins:     []string{scheme + "://" + host},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute, TimeoutUVD: 5 * time.Minute},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute, TimeoutUVD: 5 * time.Minute},
		},
	})
	if err != nil {
		return nil, "", "passkeys do not work at this address: " + err.Error()
	}
	return wa, name, ""
}

// passkeys: GET /api/auth/passkeys — the account's passkeys and whether
// they work at the address in use.
func (s *Server) passkeys(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) {
		return
	}
	list, err := s.Auth.Passkeys(r.Context(), u.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	_, rpID, why := relyingParty(r)
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": list, "here": rpID, "why": why})
}

const maxPasskeyName = 64

// passkeyBegin: POST /api/auth/passkeys/begin {password, name} — the
// options for the browser to make a passkey.
func (s *Server) passkeyBegin(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) {
		return
	}
	var body struct {
		Password string `json:"password"`
		Name     string `json:"name"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || utf8.RuneCountInString(body.Name) > maxPasskeyName || strings.ContainsAny(body.Name, "\r\n\t") {
		writeError(w, http.StatusBadRequest, "name: 1 to 64 characters on one line")
		return
	}
	wa, rpID, why := relyingParty(r)
	if why != "" {
		writeError(w, http.StatusBadRequest, why)
		return
	}
	if !s.confirmPassword(w, r, u, body.Password) {
		return
	}
	s.confirmed(r, u)
	pu, err := s.Auth.PasskeyUser(r.Context(), u.ID, rpID, true)
	if err != nil {
		s.internal(w, err)
		return
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(pu.Credentials))
	for _, c := range pu.Credentials {
		exclude = append(exclude, c.Descriptor())
	}
	creation, session, err := wa.BeginRegistration(pu,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(exclude))
	if err != nil {
		s.internal(w, err)
		return
	}
	token, err := s.passkeyCeremonies.issue(&ceremony{kind: "register", owner: accountPrompts(u), userID: u.ID, name: body.Name, rpID: rpID, session: *session})
	if err != nil {
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ceremony": token, "options": creation})
}

// passkeyFinish: POST /api/auth/passkeys/finish {ceremony, credential} —
// the browser's answer; stored, every other session of the account ends.
func (s *Server) passkeyFinish(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) {
		return
	}
	var body struct {
		Ceremony   string          `json:"ceremony"`
		Credential json.RawMessage `json:"credential"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	x := s.passkeyCeremonies.take(body.Ceremony, "register")
	if x == nil || x.userID != u.ID {
		writeError(w, http.StatusBadRequest, "add the passkey again: the prompt was not answered in time")
		return
	}
	wa, rpID, why := relyingParty(r)
	if why != "" || rpID != x.rpID {
		writeError(w, http.StatusBadRequest, "add the passkey again at the same address")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body.Credential)
	if err != nil {
		writeError(w, http.StatusBadRequest, "not a passkey: "+protocolDetail(err))
		return
	}
	pu, err := s.Auth.PasskeyUser(r.Context(), u.ID, rpID, false)
	if err != nil {
		s.internal(w, err)
		return
	}
	cred, err := wa.CreateCredential(pu, x.session, parsed)
	if err != nil {
		writeError(w, http.StatusBadRequest, "passkey refused: "+protocolDetail(err))
		return
	}
	if err := s.Auth.AddPasskey(r.Context(), u.ID, x.name, rpID, cred); err != nil {
		if errors.Is(err, auth.ErrTooManyPasskeys) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if strings.Contains(err.Error(), "UNIQUE") {
			writeError(w, http.StatusConflict, "this passkey is already added")
			return
		}
		s.internal(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "passkey-add", u.Username, x.name+" at "+rpID+"; other sessions ended")
	s.freshSession(w, r, u, map[string]any{"ok": true})
}

// passkeyDelete: POST /api/auth/passkeys/{id}/delete {password}.
func (s *Server) passkeyDelete(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if !s.confirmPassword(w, r, u, body.Password) {
		return
	}
	s.confirmed(r, u)
	name, found, err := s.Auth.DeletePasskey(r.Context(), u.ID, id)
	if err != nil {
		s.internal(w, err)
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "no such passkey")
		return
	}
	s.Store.Log(r.Context(), u, "passkey-delete", u.Username, name+"; other sessions ended")
	s.freshSession(w, r, u, map[string]any{"ok": true})
}

// passkeyLoginBegin: POST /api/auth/passkey/begin {session} — a sign-in
// without a name: the browser offers the passkeys it has for this host.
func (s *Server) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Session string `json:"session"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.Session != "" && body.Session != "cookie" {
		writeError(w, http.StatusBadRequest, `session must be "cookie" or absent`)
		return
	}
	wa, rpID, why := relyingParty(r)
	if why != "" {
		writeError(w, http.StatusBadRequest, why)
		return
	}
	if blocked, _ := s.Auth.Throttle.BlockedFrom(anonKey(clientIP(r)), clientIP(r), ""); blocked {
		writeError(w, http.StatusTooManyRequests, "too many failed sign-ins; try again later")
		return
	}
	assertion, session, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.internal(w, err)
		return
	}
	token, err := s.passkeyCeremonies.issue(&ceremony{kind: "login", owner: "from " + auth.NetKey(clientIP(r)), rpID: rpID, cookie: body.Session == "cookie", session: *session})
	if err != nil {
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ceremony": token, "options": assertion})
}

// passkeyLoginFinish: POST /api/auth/passkey/finish {ceremony, credential}.
// The authenticator checked the person (PIN, fingerprint: user
// verification required), so the passkey is the whole sign-in, a second
// factor included.
func (s *Server) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Ceremony   string          `json:"ceremony"`
		Credential json.RawMessage `json:"credential"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	ip := clientIP(r)
	x := s.passkeyCeremonies.take(body.Ceremony, "login")
	if x == nil || x.userID != 0 {
		writeError(w, http.StatusUnauthorized, "sign in again: the passkey was not used in time")
		return
	}
	wa, rpID, why := relyingParty(r)
	if why != "" || rpID != x.rpID {
		writeError(w, http.StatusUnauthorized, "sign in again at the same address")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body.Credential)
	if err != nil {
		writeError(w, http.StatusBadRequest, "not a passkey: "+protocolDetail(err))
		return
	}
	var pu *auth.PasskeyUser
	handler := func(rawID, handle []byte) (webauthn.User, error) {
		id, err := s.Auth.PasskeyOwner(r.Context(), rawID, handle, rpID)
		if err != nil {
			return nil, errors.New("unknown passkey")
		}
		pu, err = s.Auth.PasskeyUser(r.Context(), id, rpID, false)
		return pu, err
	}
	_, cred, err := wa.ValidatePasskeyLogin(handler, x.session, parsed)
	// an unknown passkey counts for the address alone (no account to
	// count it for); a known one like a wrong password of its account
	name, device := anonKey(ip), ""
	if pu != nil {
		name, device = pu.Name, s.knownDevice(r, pu.Name)
	}
	if blocked, _ := s.Auth.Throttle.BlockedFrom(name, ip, device); blocked {
		writeError(w, http.StatusTooManyRequests, "too many failed sign-ins; try again later")
		return
	}
	if err != nil {
		s.Auth.Throttle.FailFrom(name, ip, device)
		logged := ""
		if pu != nil {
			logged = pu.Name
		}
		s.Store.Log(r.Context(), nil, "login-failed", logged, "passkey not accepted")
		s.signInFailed(ip, logged, pu != nil)
		writeError(w, http.StatusUnauthorized, "passkey not accepted")
		return
	}
	if !s.passkeyUsed(w, r, pu, cred) {
		return
	}
	s.Auth.Throttle.SuccessFrom(name, device)
	u, err := s.Auth.UserByID(r.Context(), pu.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	s.finishLogin(w, r, u, x.cookie, "passkey")
}

// passkeyUsed records a passkey sign-in; a counter that went back (a copy
// of the key may exist) refuses it and the passkey from then on.
func (s *Server) passkeyUsed(w http.ResponseWriter, r *http.Request, pu *auth.PasskeyUser, cred *webauthn.Credential) bool {
	clone := cred.Authenticator.CloneWarning
	if err := s.Auth.UsePasskey(r.Context(), cred, clone); err != nil {
		s.internal(w, err)
		return false
	}
	if clone {
		s.Store.Log(r.Context(), nil, "passkey-clone", pu.Name, clientIP(r)+": its sign counter went back; refused from now on")
		writeError(w, http.StatusUnauthorized, "passkey refused: its counter went back, a copy of it may exist; sign in otherwise and add a new one")
		return false
	}
	return true
}

// loginPasskeyOptions: POST /api/auth/login/2fa/passkey {challenge} — the
// password was right; the options for the account's passkeys of this host.
func (s *Server) loginPasskeyOptions(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Challenge string `json:"challenge"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	ch := s.challenges.get(body.Challenge)
	if ch == nil {
		writeError(w, http.StatusUnauthorized, "sign in again: the code was not entered in time")
		return
	}
	wa, rpID, why := relyingParty(r)
	if why != "" {
		writeError(w, http.StatusBadRequest, why)
		return
	}
	pu, err := s.Auth.PasskeyUser(r.Context(), ch.userID, rpID, false)
	if err != nil {
		s.internal(w, err)
		return
	}
	if len(pu.Credentials) == 0 {
		writeError(w, http.StatusBadRequest, "no passkey of this account works at "+rpID+": use the address it was added at, or a code")
		return
	}
	assertion, session, err := wa.BeginLogin(pu, webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		s.internal(w, err)
		return
	}
	s.challenges.setPasskey(body.Challenge, rpID, session)
	writeJSON(w, http.StatusOK, map[string]any{"options": assertion})
}

// checkPasskeyStep checks the passkey answer of the second step.
func (s *Server) checkPasskeyStep(w http.ResponseWriter, r *http.Request, ch *challenge, raw json.RawMessage) (ok, answered bool) {
	wa, rpID, why := relyingParty(r)
	if why != "" || ch.passkey == nil || rpID != ch.rpID {
		return false, false
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return false, false
	}
	pu, err := s.Auth.PasskeyUser(r.Context(), ch.userID, rpID, false)
	if err != nil {
		s.internal(w, err)
		return false, true
	}
	cred, err := wa.ValidateLogin(pu, *ch.passkey, parsed)
	if err != nil {
		return false, false
	}
	if !s.passkeyUsed(w, r, pu, cred) {
		return false, true
	}
	return true, false
}

// passkeyAnswer: a passkey in place of the code, inside a session.
type passkeyAnswer struct {
	Ceremony   string          `json:"ceremony"`
	Credential json.RawMessage `json:"credential"`
}

// passkeyConfirmBegin: POST /api/auth/passkeys/confirm - the prompt for one
// of the account's own passkeys, before what asks who is there again.
func (s *Server) passkeyConfirmBegin(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var body struct{}
	if !sessionOnly(w, u) || !readJSON(w, r, &body) {
		return
	}
	wa, rpID, why := relyingParty(r)
	if why != "" {
		writeError(w, http.StatusBadRequest, why)
		return
	}
	pu, err := s.Auth.PasskeyUser(r.Context(), u.ID, rpID, false)
	if err != nil {
		s.internal(w, err)
		return
	}
	if len(pu.Credentials) == 0 {
		writeError(w, http.StatusBadRequest, "no passkey of this account works at "+rpID+": use the address it was added at, or a code")
		return
	}
	assertion, session, err := wa.BeginLogin(pu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.internal(w, err)
		return
	}
	token, err := s.passkeyCeremonies.issue(&ceremony{kind: "confirm", owner: accountPrompts(u), userID: u.ID, rpID: rpID, session: *session})
	if err != nil {
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ceremony": token, "options": assertion})
}

// confirmPasskey checks the answer to that prompt; false: answered.
func (s *Server) confirmPasskey(w http.ResponseWriter, r *http.Request, u *auth.User, a *passkeyAnswer) bool {
	no := func() bool {
		s.notConfirmed(w, r, u, auth.ErrBadCode, "confirm with your passkey: it was not used, or not accepted")
		return false
	}
	if a == nil {
		return no()
	}
	x := s.passkeyCeremonies.take(a.Ceremony, "confirm")
	wa, rpID, why := relyingParty(r)
	if x == nil || x.userID != u.ID || why != "" || rpID != x.rpID {
		return no()
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(a.Credential)
	if err != nil {
		return no()
	}
	pu, err := s.Auth.PasskeyUser(r.Context(), u.ID, rpID, false)
	if err != nil {
		s.internal(w, err)
		return false
	}
	cred, err := wa.ValidateLogin(pu, x.session, parsed)
	if err != nil {
		return no()
	}
	return s.passkeyUsed(w, r, pu, cred)
}

// anonKey: the throttle's name for sign-ins with a passkey of no account,
// one per address (never a real user name: those have no NUL).
func anonKey(ip string) string { return "\x00passkey " + ip }

// protocolDetail: what go-webauthn says is wrong, without its internals.
func protocolDetail(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) && pe.Details != "" {
		return pe.Details
	}
	return "invalid"
}
