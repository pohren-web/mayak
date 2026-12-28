package api

import (
	"errors"
	"net/http"

	"mayak/internal/auth"
	"mayak/internal/selfupdate"
)

// mayakUpdate: whether a newer Mayak is out (SPEC M0.8) — for those who run
// the installation (a superadmin or an admin of every site), like Settings.
func (s *Server) mayakUpdate(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.settingsAllowed(w, u) {
		return
	}
	if s.Self == nil {
		writeError(w, http.StatusNotFound, "not available")
		return
	}
	writeJSON(w, http.StatusOK, s.Self.Status(r.Context()))
}

// mayakUpdateCheck reads the release feed now (at most once a minute).
func (s *Server) mayakUpdateCheck(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.settingsAllowed(w, u) {
		return
	}
	if s.Self == nil {
		writeError(w, http.StatusNotFound, "not available")
		return
	}
	err := s.Self.Check(r.Context(), true)
	outcome := "checked"
	switch {
	case errors.Is(err, selfupdate.ErrOff):
		writeError(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, selfupdate.ErrTooSoon):
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	case err != nil:
		outcome = err.Error()
	}
	s.Store.Log(r.Context(), u, "mayak-update-check", "Mayak release feed", outcome)
	writeJSON(w, http.StatusOK, s.Self.Status(r.Context()))
}
