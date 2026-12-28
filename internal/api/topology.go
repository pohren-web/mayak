package api

// Topology map (SPEC M12): GET builds it from what the polls stored; the
// layout put by hand is kept per view for everyone. Saving or resetting a
// layout changes nothing on a router: admins of the view's site may do it.

import (
	"cmp"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

// maxTopoNodes: a layout with more positions than any map has nodes is a mistake.
const maxTopoNodes = 5000

// topologyView reads ?site= (a site id, "none" for the devices without a
// site, absent for all) and checks u may see it.
func (s *Server) topologyView(w http.ResponseWriter, r *http.Request, u *auth.User, q map[string]string) (*int64, bool, bool) {
	v, set := q["site"]
	switch {
	case !set || v == "":
		return nil, false, true
	case v == "none":
		if !u.SeesSiteless() {
			writeError(w, http.StatusForbidden, "devices without a site are seen by admins only")
			return nil, false, false
		}
		return nil, true, true
	}
	id, err := strconv.ParseInt(v, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, `site: a site id or "none"`)
		return nil, false, false
	}
	if _, err := s.Store.GetSite(r.Context(), id); err != nil {
		s.fail(w, err)
		return nil, false, false
	}
	if !u.CanAccessSite(&id) {
		writeError(w, http.StatusForbidden, "forbidden")
		return nil, false, false
	}
	return &id, false, true
}

// seesPlan: the plan of the whole fleet may show the floors of every site.
func seesPlan(u *auth.User, site *int64, none bool) bool {
	return site != nil || none || u.Unrestricted()
}

func (s *Server) getTopology(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site", "dir", "ports")
	if !ok {
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok {
		return
	}
	if v := q["ports"]; v != "" && v != "1" {
		writeError(w, http.StatusBadRequest, "ports: 1 or absent")
		return
	}
	dir, ok := drawn(w, q)
	if !ok {
		return
	}
	top, err := s.Store.Topology(r.Context(), u, site, none, dir == "down")
	if err == nil && !seesPlan(u, site, none) {
		top.Plan = nil
	} else if err == nil && dir == "plan" {
		err = s.Store.PlaceOnPlan(r.Context(), top)
	}
	if err == nil {
		top.Notes = []fleet.MapNote{}
		if seesPlan(u, site, none) { // what people wrote on the map of all sites names sites of others
			top.Notes, err = s.Store.MapNotes(r.Context(), layoutView(site, none, dir))
		}
	}
	if err == nil && q["ports"] == "1" {
		err = s.Store.Faces(r.Context(), u, top)
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, top)
}

// drawn reads ?dir=: which way the tree is drawn, right (from left to right)
// when absent, or that it stands on the plan. Each has a layout of its own.
func drawn(w http.ResponseWriter, q map[string]string) (dir string, ok bool) {
	switch q["dir"] {
	case "", "right":
		return "right", true
	case "down", "plan":
		return q["dir"], true
	}
	writeError(w, http.StatusBadRequest, "dir: right, down or plan")
	return "", false
}

func layoutView(site *int64, none bool, dir string) string {
	if dir == "plan" {
		return fleet.PlanView(site, none)
	}
	return fleet.TopologyView(site, none, dir == "down")
}

// mayLayout: admins of the view (the whole fleet's view: of every site).
func mayLayout(w http.ResponseWriter, u *auth.User, site *int64, none bool) bool {
	switch {
	case !u.AtLeast("admin"):
		writeError(w, http.StatusForbidden, "the layout is arranged by admins")
	case site == nil && !none && !u.Unrestricted():
		writeError(w, http.StatusForbidden, "the layout of all sites is arranged by admins of every site; open one site")
	default:
		return true
	}
	return false
}

func nodeKey(k string) bool {
	return len(k) <= 300 && (strings.HasPrefix(k, "d:") || strings.HasPrefix(k, "n:") || strings.HasPrefix(k, "s:") || strings.HasPrefix(k, "i:"))
}

// putTopologyShown keeps for everyone what of a view is drawn: the device the
// tree starts from, what is left out, what is folded.
func (s *Server) putTopologyShown(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site")
	if !ok {
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok || !mayLayout(w, u, site, none) {
		return
	}
	var body fleet.TopoShown
	if !readJSON(w, r, &body) {
		return
	}
	if len(body.Hidden)+len(body.Folded) > maxTopoNodes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("layout: at most %d nodes", maxTopoNodes))
		return
	}
	if body.Root != "" && !nodeKey(body.Root) || slices.ContainsFunc(append(slices.Clone(body.Hidden), body.Folded...), func(k string) bool { return !nodeKey(k) }) {
		writeError(w, http.StatusBadRequest, "layout: a node is d:<id>, n:<key>, s:<device>:<port> or i:<device>:<port>")
		return
	}
	view := fleet.TopologyView(site, none, false)
	if err := s.Store.SaveTopologyShown(r.Context(), view, body); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(site), "topology-shown", view, fmt.Sprintf("root %s, %d hidden, %d folded", cmp.Or(body.Root, "automatic"), len(body.Hidden), len(body.Folded)))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) putTopologyLayout(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site", "dir")
	if !ok {
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok || !mayLayout(w, u, site, none) {
		return
	}
	dir, ok := drawn(w, q)
	if !ok {
		return
	}
	var body struct {
		Layout map[string]fleet.TopoPos `json:"layout"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if len(body.Layout) > maxTopoNodes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("layout: at most %d nodes", maxTopoNodes))
		return
	}
	for k, p := range body.Layout {
		if !nodeKey(k) {
			writeError(w, http.StatusBadRequest, "layout: a node is d:<id>, n:<key>, s:<device>:<port> or i:<device>:<port>")
			return
		}
		if math.IsNaN(p.X) || math.IsNaN(p.Y) || math.Abs(p.X) > 1e6 || math.Abs(p.Y) > 1e6 {
			writeError(w, http.StatusBadRequest, "layout: x and y within ±1 000 000")
			return
		}
	}
	view := layoutView(site, none, dir)
	if err := s.Store.SaveTopologyLayout(r.Context(), view, body.Layout); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(site), "topology-layout", view, fmt.Sprintf("%d node(s) placed", len(body.Layout)))
	writeJSON(w, http.StatusOK, map[string]any{"saved": len(body.Layout)})
}

func (s *Server) deleteTopologyLayout(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site", "dir")
	if !ok {
		return
	}
	site, none, ok := s.topologyView(w, r, u, q)
	if !ok || !mayLayout(w, u, site, none) {
		return
	}
	dir, ok := drawn(w, q)
	if !ok {
		return
	}
	view := layoutView(site, none, dir)
	if err := s.Store.SaveTopologyLayout(r.Context(), view, nil); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(site), "topology-layout-reset", view, "")
	w.WriteHeader(http.StatusNoContent)
}
