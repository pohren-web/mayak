package api

// Presets (SPEC M6.8): named filters (the filter language of M6.1) to pick
// the same routers again on the Commands and Upgrades pages. Operators and
// admins share them with those who see every site a preset was made for;
// only its owner or an admin of those sites changes it (REVIEW R21). A
// preset only selects — every run or schedule is still confirmed on its own.

import (
	"net/http"
	"strings"
	"unicode/utf8"

	"mayak/internal/auth"
	"mayak/internal/ops"
)

func (s *Server) listPresets(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.templatesAllowed(w, u) {
		return
	}
	list, err := s.Store.Presets(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) savePreset(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var id int64
	if r.Method == http.MethodPut {
		var ok bool
		if id, ok = pathID(w, r, "id"); !ok {
			return
		}
	}
	var in struct {
		Name   string `json:"name"`
		Filter string `json:"filter"`
	}
	if !readJSON(w, r, &in) || !s.templatesAllowed(w, u) {
		return
	}
	name, filter := strings.TrimSpace(in.Name), strings.TrimSpace(in.Filter)
	switch {
	case name == "" || utf8.RuneCountInString(name) > 60:
		writeError(w, http.StatusBadRequest, "name: 1 to 60 characters")
		return
	case filter == "" || utf8.RuneCountInString(filter) > 500:
		writeError(w, http.StatusBadRequest, "filter: 1 to 500 characters")
		return
	}
	if _, err := ops.ParseFilter(filter); err != nil {
		writeError(w, http.StatusBadRequest, "filter: "+err.Error())
		return
	}
	if id != 0 && !s.presetChangeable(w, r, u, id) {
		return
	}
	id, err := s.Store.SavePreset(r.Context(), id, name, filter, u)
	if err != nil {
		s.fail(w, err)
		return
	}
	action, status := "preset-update", http.StatusOK
	if r.Method == http.MethodPost {
		action, status = "preset-create", http.StatusCreated
	}
	s.Store.LogAt(r.Context(), u, madeSites(u.Making()), action, name, filter)
	writeJSON(w, status, map[string]any{"id": id})
}

// madeSites: the sites of what a user makes or changes (a template, a
// preset), for the activity log — nil when made for every site.
func madeSites(m auth.Made) []int64 {
	if m.All {
		return nil
	}
	return m.Sites
}

func (s *Server) deletePreset(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.templatesAllowed(w, u) || !s.presetChangeable(w, r, u, id) {
		return
	}
	name, err := s.Store.DeletePreset(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, madeSites(u.Making()), "preset-delete", name, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// presetChangeable: u sees the preset (404 otherwise) and may change it —
// its owner or an admin of every site it was made for (REVIEW R21).
func (s *Server) presetChangeable(w http.ResponseWriter, r *http.Request, u *auth.User, id int64) bool {
	p, err := s.Store.Preset(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return false
	}
	if !p.MayChange {
		writeError(w, http.StatusForbidden, "only its owner or an admin who sees every site it was made for may change this preset")
		return false
	}
	return true
}
