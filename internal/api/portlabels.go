package api

import (
	"net/http"

	"mayak/internal/auth"
)

// portLabels (SPEC M16.12): ports of the devices the user sees whose comment
// names another device than the neighbours seen on them. Read-only, from what
// the polls stored.
func (s *Server) portLabels(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	rows, err := s.Store.PortLabels(r.Context(), u)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows})
}
