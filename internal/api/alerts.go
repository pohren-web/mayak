package api

// Active metric alerts (SPEC M3.7) of the devices the user sees.

import (
	"net/http"
	"strconv"

	"mayak/internal/auth"
)

func (s *Server) listAlerts(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "device")
	if !ok {
		return
	}
	var id int64
	if q["device"] != "" {
		n, err := strconv.ParseInt(q["device"], 10, 64)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "device: a device id")
			return
		}
		id = n
	}
	list, err := s.Store.AlertsFor(r.Context(), u, id)
	if err != nil {
		s.internal(w, err)
		return
	}
	acks, err := s.Store.AckSetOf(r.Context(), u) // acknowledged ones leave the list (SPEC M17.3)
	if err != nil {
		s.internal(w, err)
		return
	}
	out := list[:0]
	for _, a := range list {
		if !acks.Has("alert", a.DeviceID, a.Metric) {
			out = append(out, a)
		}
	}
	writeJSON(w, http.StatusOK, out)
}
