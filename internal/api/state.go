package api

// The state of the router itself on its page (queue 63-66): flash memory,
// clock, DHCP pools, tunnels, and - for admins - the accounts on it; which
// tunnels and ports are watched. Read from the database, no router is asked.

import (
	"net/http"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

func (s *Server) routerState(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	st, err := s.Store.RouterState(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !u.AtLeast("admin") {
		st.Accounts, st.AccountsAt = nil, nil
	}
	writeJSON(w, http.StatusOK, st)
}

// putTunnels: which tunnels are watched. A setting of Mayak, nothing on the
// router: admins of the device's site.
func (s *Server) putTunnels(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.devicesAllowed(w, u) {
		return
	}
	var in struct {
		Watch []string `json:"watch"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Watch == nil {
		writeError(w, http.StatusBadRequest, "watch: a list of tunnel ids, empty for none")
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	names, err := s.Store.WatchTunnels(r.Context(), u, id, in.Watch)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-tunnels", d.Name, watchedText(names))
	s.routerState(w, r, u)
}

// putPorts: which interfaces are watched (queue 90). A setting of Mayak,
// nothing on the router: admins of the device's site.
func (s *Server) putPorts(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.devicesAllowed(w, u) {
		return
	}
	var in struct {
		Watch []string `json:"watch"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Watch == nil {
		writeError(w, http.StatusBadRequest, "watch: a list of interface names, empty for none")
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	names, err := s.Store.WatchPorts(r.Context(), u, id, in.Watch)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-ports", d.Name, watchedText(names))
	writeJSON(w, http.StatusOK, map[string]any{"watched": names})
}

func watchedText(names []string) string {
	if len(names) == 0 {
		return "watched: none"
	}
	return "watched: " + strings.Join(names, ", ")
}

// stateHistory: how the flash memory and the DHCP pools fill up (queue 72).
func (s *Server) stateHistory(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	q, ok := query(w, r, "range")
	if !ok {
		return
	}
	rng := q["range"]
	if rng == "" {
		rng = "30d"
	}
	if _, ok := fleet.FillRanges[rng]; !ok {
		writeError(w, http.StatusBadRequest, "range must be 30d or 1y")
		return
	}
	list, err := s.Store.FillHistory(r.Context(), u, id, rng)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"range": rng, "series": list})
}

// tunnels of the whole fleet (queue 71), as the polls stored them.
func (s *Server) tunnels(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	list, err := s.Store.FleetTunnels(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// watchTunnels of several devices at once; admins of their sites.
func (s *Server) watchTunnels(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.devicesAllowed(w, u) {
		return
	}
	var in struct {
		Watch   *bool             `json:"watch"`
		Tunnels []fleet.TunnelRef `json:"tunnels"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Watch == nil || len(in.Tunnels) == 0 || len(in.Tunnels) > 1000 {
		writeError(w, http.StatusBadRequest, "watch: true or false; tunnels: 1 to 1000 of { deviceId, id }")
		return
	}
	done, err := s.Store.WatchFleetTunnels(r.Context(), u, in.Tunnels, *in.Watch)
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, c := range done {
		s.Store.LogAt(r.Context(), u, fleet.At(c.Device.SiteID), "device-tunnels", c.Device.Name, watchedText(c.Names))
	}
	s.tunnels(w, r, u)
}
