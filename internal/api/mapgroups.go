package api

// Departments and the plan of the network map (queue 109, 110). Everybody who
// sees the map sees both, the departments as numbers only; admins of the site
// make them. All of it is Mayak's own: nothing goes to a router.

import (
	"bytes"
	"fmt"
	"image"
	_ "image/jpeg" // the two kinds of picture a plan may be
	_ "image/png"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/locate"
)

const (
	maxGroupWords = 20
	maxGroupWord  = 40
	maxPlanBytes  = 6 << 20
	maxPlanSide   = 8000
)

func (s *Server) getMapGroups(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site")
	if !ok {
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok {
		return
	}
	groups, err := s.Store.MapGroups(r.Context(), u, site, none)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !u.AtLeast("operator") { // the words are often people's names (ADR-0012)
		for i := range groups {
			groups[i].Words = []string{}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}

type groupInput struct {
	Name  string   `json:"name"`
	Words []string `json:"words"`
}

func readGroup(w http.ResponseWriter, r *http.Request) (in groupInput, ok bool) {
	if !readJSON(w, r, &in) {
		return in, false
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len([]rune(in.Name)) > maxMapName || strings.ContainsFunc(in.Name, unicode.IsControl) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("name: 1 to %d characters", maxMapName))
		return in, false
	}
	words := []string{}
	for _, x := range in.Words {
		if x = strings.TrimSpace(x); x == "" {
			continue
		}
		if n := len([]rune(x)); n < 2 || n > maxGroupWord || strings.ContainsFunc(x, unicode.IsControl) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("words: 2 to %d characters each", maxGroupWord))
			return in, false
		}
		words = append(words, x)
	}
	if len(words) > maxGroupWords {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("words: at most %d", maxGroupWords))
		return in, false
	}
	in.Words = words
	return in, true
}

func (s *Server) postMapGroup(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site")
	if !ok || !s.devicesAllowed(w, u) {
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok {
		return
	}
	if site == nil && !none {
		writeError(w, http.StatusBadRequest, "a department belongs to a site: open one site")
		return
	}
	in, ok := readGroup(w, r)
	if !ok {
		return
	}
	of := int64(0)
	if site != nil {
		of = *site
	}
	id, err := s.Store.SaveMapGroup(r.Context(), 0, of, in.Name, in.Words)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(site), "map-group", in.Name, strings.Join(in.Words, ", "))
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

// groupAt reads the department of the path and the site of it.
func (s *Server) groupAt(w http.ResponseWriter, r *http.Request, u *auth.User) (id int64, site *int64, name string, ok bool) {
	if !s.devicesAllowed(w, u) {
		return
	}
	if id, ok = pathID(w, r, "id"); !ok {
		return
	}
	if _, ok = query(w, r); !ok {
		return
	}
	of, name, err := s.Store.MapGroupSite(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return 0, nil, "", false
	}
	if of != 0 {
		site = &of
	}
	return id, site, name, true
}

func (s *Server) putMapGroup(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, site, _, ok := s.groupAt(w, r, u)
	if !ok {
		return
	}
	in, ok := readGroup(w, r)
	if !ok {
		return
	}
	of := int64(0)
	if site != nil {
		of = *site
	}
	if _, err := s.Store.SaveMapGroup(r.Context(), id, of, in.Name, in.Words); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(site), "map-group", in.Name, strings.Join(in.Words, ", "))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteMapGroup(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, site, name, ok := s.groupAt(w, r, u)
	if !ok {
		return
	}
	if err := s.Store.DeleteMapGroup(r.Context(), id); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(site), "map-group-deleted", name, "")
	w.WriteHeader(http.StatusNoContent)
}

// putMapGroupOf: whose a thing is, or all that is on a port or on a device.
func (s *Server) putMapGroupOf(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.devicesAllowed(w, u) {
		return
	}
	var in struct {
		DeviceID int64  `json:"deviceId"`
		Port     string `json:"port"`
		MAC      string `json:"mac"`
		Group    int64  `json:"group"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Port != "" && in.MAC != "" {
		writeError(w, http.StatusBadRequest, "a port or a MAC address, not both")
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, in.DeviceID)
	if err != nil {
		s.fail(w, err)
		return
	}
	site := int64(0)
	if d.SiteID != nil {
		site = *d.SiteID
	}
	name := ""
	if in.Group != 0 {
		var of int64
		if of, name, err = s.Store.MapGroupSite(r.Context(), u, in.Group); err != nil {
			s.fail(w, err)
			return
		}
		if of != site {
			writeError(w, http.StatusBadRequest, "the department is of another site")
			return
		}
	}
	switch {
	case in.MAC != "":
		in.MAC = locate.MAC(in.MAC)
		if ok, err := s.Store.MapHasThing(r.Context(), d.ID, in.MAC); err != nil {
			s.fail(w, err)
			return
		} else if !ok {
			writeError(w, http.StatusNotFound, "nothing with this MAC address on that device")
			return
		}
	case in.Port != "":
		known, err := s.Store.KnownInterfaces(r.Context(), d.ID)
		if err != nil {
			s.fail(w, err)
			return
		}
		if _, ok := known[in.Port]; !ok {
			writeError(w, http.StatusNotFound, "the device has no such port")
			return
		}
	}
	if err := s.Store.SayGroup(r.Context(), site, d.ID, in.Port, in.MAC, in.Group); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "map-group-of", d.Name, strings.TrimSpace(in.Port+in.MAC+" "+name))
	w.WriteHeader(http.StatusNoContent)
}

// ---- the plan

func (s *Server) getMapPlan(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site")
	if !ok {
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok {
		return
	}
	if !seesPlan(u, site, none) {
		writeError(w, http.StatusNotFound, "no plan")
		return
	}
	mime, picture, err := s.Store.MapPlanImage(r.Context(), fleet.TopologyView(site, none, false))
	if err != nil {
		s.fail(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", mime)
	h.Set("Content-Length", strconv.Itoa(len(picture)))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(picture)
}

// putMapPlan keeps the picture sent as the body. What it is, its own bytes
// say, not the header: only PNG and JPEG, which no browser runs.
func (s *Server) putMapPlan(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site")
	if !ok {
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok || !mayLayout(w, u, site, none) {
		return
	}
	picture, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPlanBytes))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the picture is larger than %d MB", maxPlanBytes>>20))
		return
	}
	c, format, err := image.DecodeConfig(bytes.NewReader(picture))
	if err != nil {
		writeError(w, http.StatusBadRequest, "the plan is a PNG or a JPEG picture")
		return
	}
	if c.Width < 50 || c.Height < 50 || c.Width > maxPlanSide || c.Height > maxPlanSide {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("the picture: 50 to %d pixels a side", maxPlanSide))
		return
	}
	view := fleet.TopologyView(site, none, false)
	p := fleet.MapPlan{Width: c.Width, Height: c.Height, At: time.Now().UnixMilli()}
	if err := s.Store.SaveMapPlan(r.Context(), view, "image/"+format, picture, p); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(site), "map-plan", view, fmt.Sprintf("%d×%d, %d KB", c.Width, c.Height, len(picture)>>10))
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) deleteMapPlan(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site")
	if !ok {
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok || !mayLayout(w, u, site, none) {
		return
	}
	view := fleet.TopologyView(site, none, false)
	if err := s.Store.DeleteMapPlan(r.Context(), view); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(site), "map-plan-deleted", view, "")
	w.WriteHeader(http.StatusNoContent)
}
