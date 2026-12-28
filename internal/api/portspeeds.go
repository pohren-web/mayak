package api

import (
	"net/http"

	"mayak/internal/auth"
)

// portSpeeds (queue 41, SPEC M4.1): running ports at 10/100 Mbit/s and
// uplinks below their usual speed, over the devices the user sees.
// Read-only, from what the polls stored.
func (s *Server) portSpeeds(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	rows, err := s.Store.PortSpeeds(r.Context(), u)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows})
}
