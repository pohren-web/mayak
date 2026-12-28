package api

// The network map corrected by hand (queue 114): admins of both ends draw a
// line and give a name on the map. Kept in Mayak; nothing goes to a router.

import (
	"cmp"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/locate"
)

// mapText: a name or a note of the map.
func mapText(w http.ResponseWriter, what string, v *string) bool {
	*v = strings.TrimSpace(*v)
	if len([]rune(*v)) > maxMapName || strings.ContainsFunc(*v, unicode.IsControl) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("%s: at most %d characters", what, maxMapName))
		return false
	}
	return true
}

func (s *Server) postMapLine(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.devicesAllowed(w, u) {
		return
	}
	if _, ok := query(w, r); !ok {
		return
	}
	var in struct {
		A     int64  `json:"a"`
		B     int64  `json:"b"`
		APort string `json:"aPort"`
		BPort string `json:"bPort"`
		Note  string `json:"note"`
	}
	if !readJSON(w, r, &in) || !mapText(w, "note", &in.Note) {
		return
	}
	if in.A == in.B {
		writeError(w, http.StatusBadRequest, "a line joins two devices")
		return
	}
	var ends [2]*fleet.Device
	for i, e := range []struct {
		id   int64
		port string
	}{{in.A, in.APort}, {in.B, in.BPort}} {
		d, err := s.Store.GetDevice(r.Context(), u, e.id)
		if err != nil {
			s.fail(w, err)
			return
		}
		ends[i] = d
		if e.port == "" {
			continue
		}
		known, err := s.Store.KnownInterfaces(r.Context(), d.ID)
		if err != nil {
			s.fail(w, err)
			return
		}
		if _, ok := known[e.port]; !ok {
			writeError(w, http.StatusNotFound, "the device has no such port")
			return
		}
	}
	id, err := s.Store.DrawLine(r.Context(), u, in.A, in.B, in.APort, in.BPort, in.Note)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(ends[0].SiteID, ends[1].SiteID), "map-line", ends[0].Name+" - "+ends[1].Name, strings.TrimSpace(strings.TrimSuffix(in.APort+" - "+in.BPort, " - ")+" "+in.Note))
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (s *Server) deleteMapLine(w http.ResponseWriter, r *http.Request, u *auth.User) {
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
	a, b, err := s.Store.EraseLine(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(a.SiteID, b.SiteID), "map-line-deleted", a.Name+" - "+b.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) putMapName(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.devicesAllowed(w, u) {
		return
	}
	if _, ok := query(w, r); !ok {
		return
	}
	var in struct {
		Node string `json:"node"`
		Name string `json:"name"`
	}
	if !readJSON(w, r, &in) || !mapText(w, "name", &in.Name) {
		return
	}
	id, iface, ok := fleet.MapNamed(in.Node)
	if !ok || len(iface) > 200 {
		writeError(w, http.StatusBadRequest, "node: d:<id> or s:<device>:<port>")
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if iface != "" {
		known, err := s.Store.KnownInterfaces(r.Context(), d.ID)
		if err != nil {
			s.fail(w, err)
			return
		}
		if _, ok := known[iface]; !ok {
			writeError(w, http.StatusNotFound, "the device has no such port")
			return
		}
	}
	if err := s.Store.NameOnMap(r.Context(), d.ID, iface, in.Name); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "map-name", d.Name, strings.TrimSpace(iface+" "+in.Name))
	w.WriteHeader(http.StatusNoContent)
}

// ---- questions about the map (queue 115), read by MCP; no router is asked

func (s *Server) getMapConnected(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "device", "port")
	if !ok {
		return
	}
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "operators and up see what is connected to the ports")
		return
	}
	d, ok := s.askedDevice(w, r, u, q["device"])
	if !ok {
		return
	}
	if port := q["port"]; port != "" {
		known, err := s.Store.KnownInterfaces(r.Context(), d.ID)
		if err != nil {
			s.fail(w, err)
			return
		}
		if _, ok := known[port]; !ok {
			writeError(w, http.StatusNotFound, "the device has no such port")
			return
		}
	}
	out, err := s.Store.ConnectedTo(r.Context(), u, d, q["port"])
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) askedDevice(w http.ResponseWriter, r *http.Request, u *auth.User, v string) (*fleet.Device, bool) {
	id, err := strconv.ParseInt(v, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "device: a device id")
		return nil, false
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return nil, false
	}
	return d, true
}

func (s *Server) getMapPath(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "device", "mac")
	if !ok {
		return
	}
	if (q["device"] == "") == (q["mac"] == "") {
		writeError(w, http.StatusBadRequest, "device or mac: one of them")
		return
	}
	id, port, name := q["device"], "", ""
	if mac := q["mac"]; mac != "" {
		if !u.AtLeast("operator") {
			writeError(w, http.StatusForbidden, "operators and up see what is connected to the ports")
			return
		}
		if mac = locate.MAC(mac); mac == "" {
			writeError(w, http.StatusBadRequest, "mac: a whole MAC address")
			return
		}
		at, p, n, err := s.Store.PlaceOf(r.Context(), u, mac)
		if err != nil {
			s.fail(w, err)
			return
		}
		id, port, name = strconv.FormatInt(at, 10), p, cmp.Or(n, mac)
	}
	d, ok := s.askedDevice(w, r, u, id)
	if !ok {
		return
	}
	way, err := s.Store.Way(r.Context(), u, d)
	if err != nil {
		s.fail(w, err)
		return
	}
	if name != "" {
		way.From, way.Port = name, port
	}
	writeJSON(w, http.StatusOK, way)
}

func (s *Server) getMapLost(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site")
	if !ok {
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok {
		return
	}
	out, err := s.Store.LostOnMap(r.Context(), u, site, none)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
