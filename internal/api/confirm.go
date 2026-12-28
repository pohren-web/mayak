package api

// The current password (and the code) asked again inside a session: changing
// the password, adding or deleting a passkey, setting the second factor up or
// switching it off. An open session of somebody else - a copied token, an unlocked screen -
// must not be a place to guess the password without a limit (audit D18).

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"

	"mayak/internal/auth"
)

// confirmTry takes one try of this session before anything is compared; false:
// answered with 429. The count is the session's own: a session that guesses
// neither locks the owner out of signing in nor stops the owner's other
// sessions from changing the password.
func (s *Server) confirmTry(w http.ResponseWriter, r *http.Request, u *auth.User) bool {
	ok, first, wait := s.Auth.Throttle.Take(confirmKey(r, u))
	if ok {
		return true
	}
	if first {
		s.Store.Log(r.Context(), u, "password-check-throttled", u.Username, "too many wrong passwords or codes in one session, from "+clientIP(r))
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	writeError(w, http.StatusTooManyRequests, "too many wrong passwords; try again later")
	return false
}

func confirmKey(r *http.Request, u *auth.User) string {
	if sess, _ := r.Context().Value(sessionKey).(*auth.Session); sess != nil {
		return fmt.Sprintf("session %d", sess.ID)
	}
	return fmt.Sprintf("user %d", u.ID)
}

func (s *Server) confirmed(r *http.Request, u *auth.User) {
	s.Auth.Throttle.Untake(confirmKey(r, u))
}

// notConfirmed answers a check that failed with err: 403 with message when
// the password or code is wrong, 500 for anything else.
func (s *Server) notConfirmed(w http.ResponseWriter, r *http.Request, u *auth.User, err error, message string) {
	if !errors.Is(err, auth.ErrInvalid) && !errors.Is(err, auth.ErrNoUser) && !errors.Is(err, auth.ErrBadCode) {
		s.internal(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "password-check-failed", u.Username, message+", from "+clientIP(r))
	writeError(w, http.StatusForbidden, message)
}

// confirmPassword: the user's password again; false: answered.
func (s *Server) confirmPassword(w http.ResponseWriter, r *http.Request, u *auth.User, password string) bool {
	if !s.confirmTry(w, r, u) {
		return false
	}
	if _, err := s.Auth.CheckPassword(r.Context(), u.Username, password); err != nil {
		s.notConfirmed(w, r, u, err, "current password incorrect")
		return false
	}
	return true
}
