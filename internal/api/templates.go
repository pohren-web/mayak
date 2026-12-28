package api

// Templates (SPEC M6.5): commands, or a script for /system script, seen by
// operators and admins, changed only by their owner or an admin who sees
// every site they were made for (REVIEW R15). A template never runs by
// itself: it becomes the command of a bulk run, which then goes through the
// confirmation and the safety stop like any other (ADR-0005).

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/ops"
)

type templateView struct {
	fleet.TemplateRow
	Warnings  []string `json:"warnings"`
	MayChange bool     `json:"mayChange"` // for this user (REVIEW R15)
}

func viewOf(t fleet.TemplateRow, u *auth.User) templateView {
	w := ops.Warnings(t.Body)
	if w == nil {
		w = []string{}
	}
	return templateView{t, w, u.MayChange(t.OwnerID, t.Made)}
}

const notYourTemplate = "only its owner or an admin who sees every site it was made for may change this template"

// changeable: the template exists and u may change it (REVIEW R15).
func (s *Server) changeable(w http.ResponseWriter, r *http.Request, u *auth.User, id int64) bool {
	t, err := s.Store.Template(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return false
	}
	if !u.MayChange(t.OwnerID, t.Made) {
		writeError(w, http.StatusForbidden, notYourTemplate)
		return false
	}
	return true
}

func (s *Server) templatesAllowed(w http.ResponseWriter, u *auth.User) bool {
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "forbidden")
		return false
	}
	return true
}

func (s *Server) listTemplates(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.templatesAllowed(w, u) {
		return
	}
	list, err := s.Store.Templates(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	out := make([]templateView, 0, len(list))
	for _, t := range list {
		out = append(out, viewOf(t, u))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) saveTemplate(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var id int64
	if r.Method == http.MethodPut {
		var ok bool
		if id, ok = pathID(w, r, "id"); !ok {
			return
		}
	}
	var in ops.Template
	if !readJSON(w, r, &in) || !s.templatesAllowed(w, u) {
		return
	}
	if err := in.Check(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if id != 0 && !s.changeable(w, r, u, id) {
		return
	}
	row := fleet.TemplateRow{Name: in.Name, Kind: in.Kind, Description: in.Description, Body: in.Body, ScriptName: in.ScriptName}
	id, err := s.Store.SaveTemplate(r.Context(), id, row, u)
	if err != nil {
		s.fail(w, err)
		return
	}
	action, status := "template-update", http.StatusOK
	if r.Method == http.MethodPost {
		action, status = "template-create", http.StatusCreated
	}
	s.Store.LogAt(r.Context(), u, madeSites(u.Making()), action, in.Name, in.Kind)
	t, err := s.Store.Template(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, status, viewOf(*t, u))
}

func (s *Server) deleteTemplate(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.templatesAllowed(w, u) || !s.changeable(w, r, u, id) {
		return
	}
	name, err := s.Store.DeleteTemplate(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, madeSites(u.Making()), "template-delete", name, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// renderTemplate: the command a template runs as, with its warnings. The
// Commands page shows it literally in the confirmation.
func (s *Server) renderTemplate(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	var in struct {
		Replace bool `json:"replace"`
		Run     bool `json:"run"`
	}
	if !ok || !readJSON(w, r, &in) || !s.templatesAllowed(w, u) {
		return
	}
	t, err := s.Store.Template(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	tpl := ops.Template{Name: t.Name, Kind: t.Kind, Body: t.Body, ScriptName: t.ScriptName}
	warnings := ops.Warnings(t.Body)
	if in.Replace && t.Kind == "script" {
		warnings = append(warnings, fmt.Sprintf("replaces the script %s where the router has one", t.ScriptName))
	}
	if warnings == nil {
		warnings = []string{}
	}
	// who changed it last, and when: the confirmation of the run shows it (REVIEW R15)
	writeJSON(w, http.StatusOK, map[string]any{"command": tpl.Command(in.Replace, in.Run), "warnings": warnings, "kind": t.Kind, "name": t.Name,
		"updatedBy": t.UpdatedBy, "updatedAt": t.UpdatedAt})
}

const templateFormat = "mayak-templates"

type templateFile struct {
	Format    string         `json:"format"`
	Version   int            `json:"version"`
	Exported  string         `json:"exported,omitempty"`
	Templates []ops.Template `json:"templates"`
}

func (s *Server) exportTemplates(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.templatesAllowed(w, u) {
		return
	}
	list, err := s.Store.Templates(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	f := templateFile{Format: templateFormat, Version: 1, Exported: time.Now().UTC().Format(time.RFC3339), Templates: []ops.Template{}}
	for _, t := range list {
		f.Templates = append(f.Templates, ops.Template{Name: t.Name, Kind: t.Kind, Description: t.Description, Body: t.Body, ScriptName: t.ScriptName})
	}
	w.Header().Set("Content-Disposition", `attachment; filename="mayak-templates-`+time.Now().UTC().Format("2006-01-02")+`.json"`)
	writeJSON(w, http.StatusOK, f)
}

// importTemplates checks the whole file first: one bad template and nothing
// is stored. Names that exist are skipped, replaced or renamed.
func (s *Server) importTemplates(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in struct {
		File       templateFile `json:"file"`
		OnConflict string       `json:"onConflict"`
		DryRun     bool         `json:"dryRun"`
	}
	if !readJSON(w, r, &in) || !s.templatesAllowed(w, u) {
		return
	}
	if in.File.Format != templateFormat || in.File.Version != 1 {
		writeError(w, http.StatusBadRequest, "not a Mayak templates file (format mayak-templates, version 1)")
		return
	}
	if in.OnConflict != "skip" && in.OnConflict != "replace" && in.OnConflict != "rename" {
		writeError(w, http.StatusBadRequest, "onConflict: skip, replace or rename")
		return
	}
	if len(in.File.Templates) == 0 || len(in.File.Templates) > 1000 {
		writeError(w, http.StatusBadRequest, "between 1 and 1000 templates")
		return
	}
	existing, err := s.Store.Templates(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	taken := map[string]bool{}
	mine := map[string]bool{} // u may replace it (REVIEW R15)
	for _, t := range existing {
		taken[strings.ToLower(t.Name)] = true
		mine[strings.ToLower(t.Name)] = u.MayChange(t.OwnerID, t.Made)
	}
	var notYours []string
	seen := map[string]bool{}
	var rows []fleet.TemplateRow
	var conflicts []string
	warnings := map[string][]string{}
	for i := range in.File.Templates {
		t := in.File.Templates[i]
		if err := t.Check(); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("template %d (%q): %v", i+1, t.Name, err))
			return
		}
		key := strings.ToLower(t.Name)
		if seen[key] {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("the file has %q twice", t.Name))
			return
		}
		seen[key] = true
		if taken[key] {
			conflicts = append(conflicts, t.Name)
			if !mine[key] {
				notYours = append(notYours, t.Name)
			}
		}
		if ws := ops.Warnings(t.Body); len(ws) > 0 {
			warnings[t.Name] = ws
		}
		rows = append(rows, fleet.TemplateRow{Name: t.Name, Kind: t.Kind, Description: t.Description, Body: t.Body, ScriptName: t.ScriptName})
	}
	if in.OnConflict == "replace" && len(notYours) > 0 { // nothing is stored
		writeError(w, http.StatusForbidden, "replacing "+strings.Join(notYours, ", ")+": "+notYourTemplate)
		return
	}
	if conflicts == nil {
		conflicts = []string{}
	}
	if in.DryRun {
		writeJSON(w, http.StatusOK, map[string]any{"count": len(rows), "conflicts": conflicts, "warnings": warnings})
		return
	}
	res, err := s.Store.ImportTemplates(r.Context(), rows, in.OnConflict, u)
	if err != nil {
		s.internal(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, madeSites(u.Making()), "template-import", fmt.Sprintf("%d template(s)", len(rows)),
		fmt.Sprintf("%d added, %d replaced, %d renamed, %d skipped", res.Added, res.Replaced, len(res.Renamed), len(res.Skipped)))
	writeJSON(w, http.StatusOK, map[string]any{"result": res, "conflicts": conflicts, "warnings": warnings})
}
