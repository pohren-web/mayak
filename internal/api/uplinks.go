package api

// Uplinks of a device (SPEC M17.2): the interfaces that lead to a provider,
// with their traffic over the last 24 hours and 7 days. Picking them by hand
// is a setting of Mayak, not a change to the router: admins of the device's
// site, activity log.

import (
	"net/http"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

func (s *Server) uplinkWords() string {
	if s.Settings == nil {
		return fleet.DefaultUplinkWords
	}
	return s.Settings.UplinkWords()
}

func (s *Server) getUplinks(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	v, err := s.Store.Uplinks(r.Context(), u, id, s.uplinkWords())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// uplinkQuality: how well an uplink carried (SPEC M16.3): loss, delay and
// jitter of the pings out of it, point by point.
func (s *Server) uplinkQuality(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.Store.GetDevice(r.Context(), u, id); err != nil { // before anything is said of the parameters
		s.fail(w, err)
		return
	}
	q, ok := query(w, r, "iface", "range")
	if !ok {
		return
	}
	iface, rng := q["iface"], q["range"]
	if rng == "" {
		rng = "24h"
	}
	if !fleet.ValidIfaceName(iface) {
		writeError(w, http.StatusBadRequest, "iface must be an interface name")
		return
	}
	step, ok := fleet.LinkRanges[rng]
	if !ok {
		writeError(w, http.StatusBadRequest, "range must be 24h, 7d, 30d or 1y")
		return
	}
	points, err := s.Store.LinkHistory(r.Context(), u, id, iface, rng)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"iface": iface, "range": rng, "stepMs": step.Step.Milliseconds(), "points": points})
}

func (s *Server) putUplinks(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.devicesAllowed(w, u) {
		return
	}
	var in struct {
		Interfaces *[]string `json:"interfaces"` // null: by comment again
	}
	if !readJSON(w, r, &in) {
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	var names []string
	detail := "by comment (" + s.uplinkWords() + ")"
	if in.Interfaces != nil {
		names = *in.Interfaces
		if names == nil {
			names = []string{}
		}
		detail = "picked: " + strings.Join(names, ", ")
		if len(names) == 0 {
			detail = "picked: none"
		}
	}
	if err := s.Store.SetUplinks(r.Context(), u, id, names); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-uplinks", d.Name, detail)
	v, err := s.Store.Uplinks(r.Context(), u, id, s.uplinkWords())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}
