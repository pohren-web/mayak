package api

// The reference configuration (SPEC M7.12, queue 67): rules "this command
// must be there" / "must not be there", compared with the newest complete
// backup of each device (internal/backup/reference.go). Told, never corrected; no router is asked. The
// rules and what they find are the text of configurations: admins only.
// Admins of every site write them, as the log rules.

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"mayak/internal/auth"
	"mayak/internal/backup"
	"mayak/internal/fleet"
)

func configAdmin(w http.ResponseWriter, u *auth.User) bool {
	if !u.AtLeast("admin") {
		writeError(w, http.StatusForbidden, "only admins see the reference configuration")
		return false
	}
	return true
}

func configEditor(w http.ResponseWriter, u *auth.User) bool {
	if !configAdmin(w, u) {
		return false
	}
	if !u.Unrestricted() {
		writeError(w, http.StatusForbidden, "admins of every site write the reference configuration")
		return false
	}
	return true
}

func (s *Server) configRules(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !configAdmin(w, u) || !s.backupsOn(w) {
		return
	}
	if _, ok := query(w, r); !ok {
		return
	}
	rules, err := s.Store.ConfigRules(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	out, none, err := s.Reference.Compare(r.Context(), u, rules)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out, "noBackup": none, "mayEdit": u.Unrestricted(), "presets": backup.Presets})
}

func (s *Server) readConfigRule(w http.ResponseWriter, r *http.Request, u *auth.User) (rule fleet.ConfigRule, ok bool) {
	var in struct {
		Name    string `json:"name"`
		Pattern string `json:"pattern"`
		Must    *bool  `json:"must"`
		SiteID  *int64 `json:"siteId"`
		Role    string `json:"role"`
		Enabled *bool  `json:"enabled"`
	}
	if !readJSON(w, r, &in) {
		return rule, false
	}
	rule = fleet.ConfigRule{Name: strings.TrimSpace(in.Name), Pattern: strings.TrimSpace(in.Pattern), SiteID: in.SiteID, Role: in.Role, Enabled: in.Enabled == nil || *in.Enabled, By: u.Username}
	bad := func(msg string) (fleet.ConfigRule, bool) {
		writeError(w, http.StatusBadRequest, msg)
		return rule, false
	}
	if n := utf8.RuneCountInString(rule.Name); n < 1 || n > 100 || strings.ContainsAny(rule.Name, "\x00\r\n") {
		return bad("name: 1 to 100 characters on one line")
	}
	if utf8.RuneCountInString(rule.Pattern) > 500 || strings.ContainsAny(rule.Pattern, "\x00\r\n") {
		return bad("pattern: at most 500 characters on one line")
	}
	if _, err := backup.ParsePattern(rule.Pattern); err != nil {
		return bad(err.Error())
	}
	if in.Must == nil {
		return bad("must: true (the command must be there) or false (it must not)")
	}
	rule.Must = *in.Must
	if rule.Role != "" && !fleet.ValidRole(rule.Role) {
		return bad("role: one of " + strings.Join(fleet.Roles, ", ") + ", or empty")
	}
	if rule.SiteID != nil {
		if _, err := s.Store.SiteName(r.Context(), *rule.SiteID); errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "site not found")
			return rule, false
		} else if err != nil {
			s.internal(w, err)
			return rule, false
		}
	}
	return rule, true
}

func (s *Server) saveConfigRule(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !configEditor(w, u) {
		return
	}
	var id int64
	if r.PathValue("id") != "" {
		var ok bool
		if id, ok = pathID(w, r, "id"); !ok {
			return
		}
		if _, err := s.Store.ConfigRule(r.Context(), id); err != nil {
			s.fail(w, err)
			return
		}
	}
	rule, ok := s.readConfigRule(w, r, u)
	if !ok {
		return
	}
	rule.ID = id
	saved, err := s.Store.SaveConfigRule(r.Context(), rule)
	if err != nil {
		s.fail(w, err)
		return
	}
	action, status := "config-rule-create", http.StatusCreated
	if id != 0 {
		action, status = "config-rule-update", http.StatusOK
	}
	// not the text: operators read the activity log, and it is a configuration
	s.Store.Log(r.Context(), u, action, rule.Name, "")
	out, err := s.Store.ConfigRule(r.Context(), saved)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, status, out)
}

func (s *Server) deleteConfigRule(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !configEditor(w, u) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	rule, err := s.Store.ConfigRule(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Store.DeleteConfigRule(r.Context(), id); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "config-rule-delete", rule.Name, "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// tryConfigRule: what a rule would find, before it is saved.
func (s *Server) tryConfigRule(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !configEditor(w, u) || !s.backupsOn(w) {
		return
	}
	rule, ok := s.readConfigRule(w, r, u)
	if !ok {
		return
	}
	rule.Enabled = true
	out, none, err := s.Reference.Compare(r.Context(), u, []fleet.ConfigRule{rule})
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rule": out[0], "noBackup": none})
}
