package api

// Copies of Mayak's own database (queue 56): their state and "copy now", for
// those who manage the installation, like Settings. There is no download of
// these: a plain copy holds everything Mayak knows, it is taken from the
// folder by whoever administers the computer (a sealed one: fullcopy.go).

import (
	"errors"
	"net/http"
	"time"

	"mayak/internal/auth"
	"mayak/internal/dbcopy"
)

func (s *Server) dbCopyAllowed(w http.ResponseWriter, u *auth.User) bool {
	if !u.ManagesSites() {
		writeError(w, http.StatusForbidden, "admins of every site only")
		return false
	}
	if s.Copies == nil {
		writeError(w, http.StatusNotImplemented, "no copies of the database")
		return false
	}
	return true
}

func (s *Server) dbCopyStatus(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.dbCopyAllowed(w, u) {
		return
	}
	writeJSON(w, http.StatusOK, s.Copies.Status(r.Context(), time.Now()))
}

func (s *Server) dbCopyNow(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.dbCopyAllowed(w, u) {
		return
	}
	f, err := s.Copies.Now(r.Context())
	if errors.Is(err, dbcopy.ErrBusy) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		s.Store.Log(r.Context(), u, "db-copy", "", "failed: "+err.Error())
		writeError(w, http.StatusInternalServerError, "the copy failed: "+err.Error())
		return
	}
	s.Store.Log(r.Context(), u, "db-copy", f.Name, "")
	writeJSON(w, http.StatusOK, f)
}
