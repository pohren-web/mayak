package api

import (
	"net/http"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

// notableChanges (queue 165): what changed on the routers that matters for
// their protection and no admin has seen yet.
func (s *Server) notableChanges(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !mayReadBackups(w, u) {
		return
	}
	q, ok := query(w, r, "all")
	if !ok {
		return
	}
	if q["all"] != "" && q["all"] != "1" {
		writeError(w, http.StatusBadRequest, "all: 1")
		return
	}
	list, err := s.Store.NotableChanges(r.Context(), u, q["all"] == "1")
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// seeNotable: an admin has seen it. A person says so, not an API key.
func (s *Server) seeNotable(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) || !mayReadBackups(w, u) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	c, err := s.Store.SeeNotable(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, c.DeviceID)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "config-change-seen", d.Name, "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
