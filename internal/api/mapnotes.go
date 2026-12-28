package api

import (
	"fmt"
	"math"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

const (
	maxMapNotes = 200
	maxMapNote  = 200 // letters
)

// putMapNotes keeps the captions and frames of a view for everyone (queue
// 208). Nothing on a router changes.
func (s *Server) putMapNotes(w http.ResponseWriter, r *http.Request, u *auth.User) {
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
		Notes []fleet.MapNote  `json:"notes"`
		Base  *[]fleet.MapNote `json:"base"` // what the edit began from: 409 when somebody saved meanwhile
	}
	if !readJSON(w, r, &body) {
		return
	}
	if len(body.Notes) > maxMapNotes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("notes: at most %d", maxMapNotes))
		return
	}
	for i := range body.Notes {
		n := &body.Notes[i]
		n.Text = strings.TrimSpace(n.Text)
		far := func(v float64) bool { return math.IsNaN(v) || math.Abs(v) > 1e6 }
		switch {
		case n.Kind != "text" && n.Kind != "frame":
			writeError(w, http.StatusBadRequest, "notes: kind is text or frame")
		case n.Kind == "text" && n.Text == "":
			writeError(w, http.StatusBadRequest, "notes: a caption needs a text")
		case utf8.RuneCountInString(n.Text) > maxMapNote || strings.ContainsFunc(n.Text, unicode.IsControl):
			writeError(w, http.StatusBadRequest, fmt.Sprintf("notes: a text of one line, at most %d letters", maxMapNote))
		case far(n.X) || far(n.Y) || far(n.W) || far(n.H) || n.W < 0 || n.H < 0 || n.Kind == "frame" && (n.W < 20 || n.H < 20):
			writeError(w, http.StatusBadRequest, "notes: a place within ±1 000 000, a frame of at least 20 × 20")
		default:
			continue
		}
		return
	}
	view := layoutView(site, none, dir)
	if err := s.Store.SaveMapNotes(r.Context(), view, body.Notes, body.Base); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(site), "map-notes", view, fmt.Sprintf("%d caption(s) and frame(s)", len(body.Notes)))
	writeJSON(w, http.StatusOK, map[string]any{"saved": len(body.Notes)})
}
