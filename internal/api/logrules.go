package api

// Log rules (SPEC M17.4): everyone who sees the logs sees the rules and
// what they fired on, as far as their sites go (audit D32); admins with every site
// create, change, try and delete them - a rule's scope may be any site.
// Activity log for each change.

import (
	"fmt"
	"net/http"
	"time"

	"mayak/internal/auth"
	"mayak/internal/logrules"
)

type ruleView struct {
	logrules.Rule
	LastFired *string `json:"lastFired"`
}

func (s *Server) listLogRules(w http.ResponseWriter, r *http.Request, u *auth.User) {
	rules, err := s.Store.LogRulesFor(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	last, err := s.Store.LastFired(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	fired, err := s.Store.RuleFires(r.Context(), u, 50)
	if err != nil {
		s.internal(w, err)
		return
	}
	out := []ruleView{}
	for _, x := range rules {
		v := ruleView{Rule: x}
		if t, ok := last[x.ID]; ok {
			v.LastFired = &t
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out, "fired": fired})
}

func (s *Server) rulesAllowed(w http.ResponseWriter, u *auth.User) bool {
	if !u.ManagesDevices() || !u.Unrestricted() {
		writeError(w, http.StatusForbidden, "admins of every site manage log rules")
		return false
	}
	return true
}

type ruleInput struct {
	Name     string `json:"name"`
	Pattern  string `json:"pattern"`
	Regex    bool   `json:"regex"`
	Topic    string `json:"topic"`
	Severity int    `json:"severity"`
	SiteID   *int64 `json:"siteId"`
	Tag      string `json:"tag"`
	DeviceID *int64 `json:"deviceId"`
	Count    int    `json:"count"`
	Minutes  int    `json:"minutes"`
	Quiet    int    `json:"quietMinutes"`
	Enabled  bool   `json:"enabled"`
}

func (s *Server) readRule(w http.ResponseWriter, r *http.Request, u *auth.User) (logrules.Rule, bool) {
	var in ruleInput
	if !readJSON(w, r, &in) {
		return logrules.Rule{}, false
	}
	rule := logrules.Rule{Name: in.Name, Pattern: in.Pattern, Regex: in.Regex, Topic: in.Topic, Severity: in.Severity, SiteID: in.SiteID,
		Tag: in.Tag, DeviceID: in.DeviceID, Count: in.Count, Minutes: in.Minutes, Quiet: in.Quiet, Enabled: in.Enabled, By: u.Username}
	if err := logrules.Check(&rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return rule, false
	}
	if rule.DeviceID != nil {
		if _, err := s.Store.GetDevice(r.Context(), u, *rule.DeviceID); err != nil {
			s.fail(w, err)
			return rule, false
		}
	}
	if rule.SiteID != nil && !u.CanAccessSite(rule.SiteID) {
		writeError(w, http.StatusNotFound, "site not found")
		return rule, false
	}
	return rule, true
}

func (s *Server) saveLogRule(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.rulesAllowed(w, u) {
		return
	}
	var id int64
	if r.PathValue("id") != "" {
		var ok bool
		if id, ok = pathID(w, r, "id"); !ok {
			return
		}
		if _, err := s.Store.LogRule(r.Context(), id); err != nil {
			s.fail(w, err)
			return
		}
	}
	rule, ok := s.readRule(w, r, u)
	if !ok {
		return
	}
	rule.ID = id
	saved, err := s.Store.SaveLogRule(r.Context(), rule)
	if err != nil {
		s.fail(w, err)
		return
	}
	action, status := "log-rule-create", http.StatusCreated
	if id != 0 {
		action, status = "log-rule-update", http.StatusOK
	}
	s.Store.Log(r.Context(), u, action, rule.Name, fmt.Sprintf("%q: %d line(s) in %d min, quiet %d min, enabled %v", rule.Pattern, rule.Count, rule.Minutes, rule.Quiet, rule.Enabled))
	if s.Rules != nil {
		s.Rules.Reload(r.Context())
	}
	out, err := s.Store.LogRule(r.Context(), saved)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, status, out)
}

func (s *Server) deleteLogRule(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.rulesAllowed(w, u) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	rule, err := s.Store.LogRule(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Store.DeleteLogRule(r.Context(), id); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "log-rule-delete", rule.Name, "")
	if s.Rules != nil {
		s.Rules.Reload(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// tryMaxLines: the most stored lines a try looks at (the newest of 24 h).
const tryMaxLines = 200000

type tryFire struct {
	DeviceID   int64    `json:"deviceId"`
	DeviceName string   `json:"deviceName"`
	At         string   `json:"at"`
	Lines      int      `json:"lines"`
	Sample     []string `json:"sample"`
}

func (s *Server) tryLogRule(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.rulesAllowed(w, u) {
		return
	}
	rule, ok := s.readRule(w, r, u)
	if !ok {
		return
	}
	lines, truncated, err := s.Store.RuleLines(r.Context(), u, time.Now().Add(-24*time.Hour), tryMaxLines)
	if err != nil {
		s.internal(w, err)
		return
	}
	tags, err := s.Store.DeviceTags(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	names := map[int64]string{}
	out := []tryFire{}
	for _, f := range logrules.Try(rule, lines, func(id int64) []string { return tags[id] }) {
		if _, ok := names[f.DeviceID]; !ok {
			if d, err := s.Store.GetDevice(r.Context(), u, f.DeviceID); err == nil {
				names[f.DeviceID] = d.Name
			}
		}
		out = append(out, tryFire{DeviceID: f.DeviceID, DeviceName: names[f.DeviceID], At: f.At.UTC().Format(time.DateTime), Lines: f.Lines, Sample: f.Sample})
	}
	writeJSON(w, http.StatusOK, map[string]any{"fires": out, "scanned": len(lines), "truncated": truncated})
}
