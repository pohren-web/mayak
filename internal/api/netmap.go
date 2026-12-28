package api

// The network map (SPEC M12): what is connected to the ports, read by
// internal/mapread. Operators and up see it, like every read of a
// configuration: it names people's computers and phones. Names and types
// given by hand are Mayak's own; nothing here writes to a router.

import (
	"cmp"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/locate"
	"mayak/internal/netmap"
)

const maxMapName = 60

func (s *Server) getSiteMap(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "dir")
	if !ok {
		return
	}
	down, ok := sitesDown(w, q)
	if !ok {
		return
	}
	m, err := s.Store.SiteMap(r.Context(), u, down)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func sitesDown(w http.ResponseWriter, q map[string]string) (down, ok bool) {
	if d := q["dir"]; d != "" && d != "right" && d != "down" {
		writeError(w, http.StatusBadRequest, "dir: right or down")
		return false, false
	}
	return q["dir"] == "down", true
}

// putSiteMap keeps for everyone where the sites stand on their map and which
// of them the tree starts from (queue 209); empty: as Mayak places them.
func (s *Server) putSiteMap(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "dir")
	if !ok || !mayLayout(w, u, nil, false) {
		return
	}
	down, ok := sitesDown(w, q)
	if !ok {
		return
	}
	var body struct {
		Layout map[string]fleet.TopoPos `json:"layout"`
		Root   string                   `json:"root"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	site := func(k string) bool {
		id, err := strconv.ParseInt(strings.TrimPrefix(k, "site:"), 10, 64)
		return err == nil && id >= 0 && k == fmt.Sprintf("site:%d", id)
	}
	if len(body.Layout) > maxTopoNodes || body.Root != "" && !site(body.Root) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("layout: at most %d sites, each site:<id>", maxTopoNodes))
		return
	}
	for k, p := range body.Layout {
		if !site(k) || math.IsNaN(p.X) || math.IsNaN(p.Y) || math.Abs(p.X) > 1e6 || math.Abs(p.Y) > 1e6 {
			writeError(w, http.StatusBadRequest, "layout: site:<id> with x and y within ±1 000 000")
			return
		}
	}
	view := fleet.SitesView(down)
	if err := s.Store.SaveTopologyLayout(r.Context(), view, body.Layout); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Store.SaveTopologyShown(r.Context(), fleet.SitesView(false), fleet.TopoShown{Root: body.Root}); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(nil), "topology-layout", view, fmt.Sprintf("%d site(s) placed, root %s", len(body.Layout), cmp.Or(body.Root, "automatic")))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getMapThings(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site")
	if !ok {
		return
	}
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "operators and up see what is connected to the ports")
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok {
		return
	}
	devices, err := s.Store.MapThings(r.Context(), u, site, none)
	if err != nil {
		s.fail(w, err)
		return
	}
	groups, err := s.Store.MapGroupNames(r.Context(), devices)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"minutes": s.Settings.Int("map.minutes"), "keepDays": s.Settings.Int("map.keep_days"), "devices": devices, "groups": groups})
}

// readMap asks for the tables of a view now, not when they are due.
func (s *Server) readMap(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site")
	if !ok {
		return
	}
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "operators and up see what is connected to the ports")
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok {
		return
	}
	if s.Map == nil || s.Settings.Int("map.minutes") == 0 {
		writeError(w, http.StatusConflict, "reading the switch tables is off (Settings → Network map)")
		return
	}
	sites := []int64{0}
	if site != nil {
		sites = []int64{*site}
	} else if !none {
		list, err := s.Store.ListSites(r.Context(), u)
		if err != nil {
			s.fail(w, err)
			return
		}
		if !u.SeesSiteless() {
			sites = nil
		}
		for _, x := range list {
			sites = append(sites, x.ID)
		}
	}
	for _, id := range sites {
		if !s.Map.Ask(id) {
			writeError(w, http.StatusConflict, "the switch tables are being read right now")
			return
		}
	}
	w.WriteHeader(http.StatusAccepted)
}

// putMapThing: the name and the type of a thing given by hand.
func (s *Server) putMapThing(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.devicesAllowed(w, u) {
		return
	}
	var in struct {
		DeviceID int64  `json:"deviceId"`
		MAC      string `json:"mac"`
		Name     string `json:"name"`
		Kind     string `json:"kind"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Name, in.MAC = strings.TrimSpace(in.Name), locate.MAC(in.MAC)
	switch {
	case len([]rune(in.Name)) > maxMapName || strings.ContainsFunc(in.Name, unicode.IsControl):
		writeError(w, http.StatusBadRequest, fmt.Sprintf("name: at most %d characters", maxMapName))
		return
	case in.Kind != "" && !slices.Contains(netmap.Kinds, in.Kind):
		writeError(w, http.StatusBadRequest, "kind: one of "+strings.Join(netmap.Kinds, ", "))
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, in.DeviceID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if ok, err := s.Store.MapHasThing(r.Context(), d.ID, in.MAC); err != nil {
		s.fail(w, err)
		return
	} else if !ok {
		writeError(w, http.StatusNotFound, "nothing with this MAC address on that device")
		return
	}
	site := int64(0)
	if d.SiteID != nil {
		site = *d.SiteID
	}
	if err := s.Store.SetMapName(r.Context(), site, in.MAC, fleet.MapName{Name: in.Name, Kind: in.Kind}); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "map-thing", d.Name, strings.TrimSpace(in.MAC+" "+in.Name+" "+in.Kind))
	w.WriteHeader(http.StatusNoContent)
}

// putMapPort: what a port with several things on it leads to, by hand.
func (s *Server) putMapPort(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.devicesAllowed(w, u) {
		return
	}
	var in struct {
		DeviceID int64  `json:"deviceId"`
		Port     string `json:"port"`
		Kind     string `json:"kind"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Kind != "" && !slices.Contains(netmap.PortKinds, in.Kind) {
		writeError(w, http.StatusBadRequest, "kind: one of "+strings.Join(netmap.PortKinds, ", "))
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, in.DeviceID)
	if err != nil {
		s.fail(w, err)
		return
	}
	known, err := s.Store.KnownInterfaces(r.Context(), d.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if _, ok := known[in.Port]; !ok {
		writeError(w, http.StatusNotFound, "the device has no such port")
		return
	}
	if err := s.Store.SetMapPort(r.Context(), d.ID, in.Port, in.Kind); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "map-port", d.Name, strings.TrimSpace(in.Port+" "+in.Kind))
	w.WriteHeader(http.StatusNoContent)
}
