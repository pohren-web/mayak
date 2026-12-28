package api

// The past of the network map (queue 107, 108): what the page shows as events
// and what it needs to draw the network as it was.

import (
	"net/http"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

func (s *Server) getMapHistory(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site", "hours", "loads")
	if !ok {
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok {
		return
	}
	hours := q["hours"]
	if hours == "" {
		hours = "24"
	}
	if _, ok := fleet.HistorySpans[hours]; !ok {
		writeError(w, http.StatusBadRequest, "hours: 24, 168 or 720")
		return
	}
	if v := q["loads"]; v != "" && v != "1" {
		writeError(w, http.StatusBadRequest, "loads: 1 or absent")
		return
	}
	h, err := s.Store.MapHistory(r.Context(), u, site, none, hours, q["loads"] == "1")
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h)
}

func (s *Server) forgetCable(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.devicesAllowed(w, u) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, ok := query(w, r); !ok {
		return
	}
	a, b, err := s.Store.ForgetCable(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(a.SiteID, b.SiteID), "map-cable-forgotten", a.Name+" - "+b.Name, "")
	w.WriteHeader(http.StatusNoContent)
}
