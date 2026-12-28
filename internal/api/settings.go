package api

// Settings page (SPEC M14, REVIEW MNT-4): superadmins and unrestricted admins
// read and change the live settings; a value from an environment variable is
// shown but not changed here. Every change is in the activity log.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/config"
	"mayak/internal/store"
)

func (s *Server) settingsAllowed(w http.ResponseWriter, u *auth.User) bool {
	if !u.ManagesSites() { // superadmin or an admin of every site: the settings are global
		writeError(w, http.StatusForbidden, "only a superadmin or an admin of all sites changes settings")
		return false
	}
	return true
}

// fixed: what is set at start and needs a restart (installer / service
// parameters, environment).
func (s *Server) fixed() []map[string]string {
	https := "off"
	if s.Cfg.HTTPSPort > 0 {
		https = strconv.Itoa(s.Cfg.HTTPSPort)
		if s.TLS != nil && s.TLS.SelfSigned() {
			https += " (self-signed certificate)"
		}
	}
	hosts := "addresses, localhost, this computer's name"
	if s.TLS != nil {
		hosts += ", the certificate's names"
	}
	if len(s.Cfg.AllowedHosts) > 0 {
		hosts += ", " + strings.Join(s.Cfg.AllowedHosts, ", ")
	}
	if len(s.Cfg.AllowedHosts) == 1 && s.Cfg.AllowedHosts[0] == "*" {
		hosts = "any host name"
	}
	proxies := "none"
	if len(s.Cfg.TrustedProxies) > 0 {
		var list []string
		for _, p := range s.Cfg.TrustedProxies {
			if p.IsSingleIP() {
				list = append(list, p.Addr().String())
			} else {
				list = append(list, p.String())
			}
		}
		proxies = strings.Join(list, ", ")
	}
	changes := "never (read-only installation)"
	if !s.Cfg.ReadOnly {
		changes = "only on the routers an admin marked (Devices → Writing to routers)"
		if marked, of, err := s.Store.WritesMarked(context.Background()); err == nil {
			changes = fmt.Sprintf("only on the routers an admin marked: %d of %d (Devices → Writing to routers)", marked, of)
		}
	}
	return []map[string]string{
		{"label": "Web port (HTTP)", "value": strconv.Itoa(s.Cfg.Port), "env": "PORT"},
		{"label": "HTTPS port", "value": https, "env": "HTTPS_PORT"},
		{"label": "Listen address", "value": s.Cfg.Host, "env": "HOST"},
		{"label": "Syslog listen address", "value": s.Cfg.SyslogHost, "env": "SYSLOG_HOST"},
		{"label": "Answers to", "value": hosts, "env": "ALLOWED_HOSTS"},
		{"label": "Trusted proxies", "value": proxies, "env": "TRUSTED_PROXIES"},
		{"label": "Mode", "value": s.Cfg.Provider + map[bool]string{true: " (real routers)", false: " (simulator)"}[s.Live], "env": "MAYAK_PROVIDER"},
		{"label": "Changes to routers", "value": changes, "env": "READ_ONLY"},
		{"label": "Data folder", "value": s.Cfg.DataDir, "env": "DATA_DIR"},
		{"label": "Version", "value": config.Version},
	}
}

func (s *Server) settingsView(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]any{"settings": s.Settings.View(), "fixed": s.fixed(), "storage": s.storage()})
}

// storageItem: one kind of file Mayak keeps, and the room it takes.
type storageItem struct {
	Label string `json:"label"`
	Bytes int64  `json:"bytes"`
	Files int    `json:"files"`
}

// storage: what the files of Mayak take on the disk (audit D21); empty when
// the server has no data folder (tests).
func (s *Server) storage() []storageItem {
	out := []storageItem{}
	if s.Cfg.DataDir == "" || s.Cfg.DBPath == "" {
		return out
	}
	files := func(label string, paths ...string) {
		it := storageItem{Label: label}
		for _, p := range paths {
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
				it.Bytes, it.Files = it.Bytes+st.Size(), it.Files+1
			}
		}
		out = append(out, it)
	}
	folder := func(label, dir string) {
		it := storageItem{Label: label}
		filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // not there, or gone meanwhile: nothing to count
			}
			if st, err := d.Info(); err == nil && st.Mode().IsRegular() {
				it.Bytes, it.Files = it.Bytes+st.Size(), it.Files+1
			}
			return nil
		})
		out = append(out, it)
	}
	files("Database", s.Cfg.DBPath, s.Cfg.DBPath+"-wal", s.Cfg.DBPath+"-shm")
	copies, _ := store.Copies(s.Cfg.DBPath)
	files("Copies of the database made before an upgrade", copies...)
	folder("Mirror of the configuration backups", filepath.Join(s.Cfg.DataDir, "exports"))
	folder("Country table", filepath.Join(s.Cfg.DataDir, "geoip"))
	logs, _ := filepath.Glob(filepath.Join(config.LogDir(s.Cfg.DataDir), "mayak.log*"))
	files("Log of the service", logs...)
	return out
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.settingsAllowed(w, u) {
		return
	}
	s.settingsView(w)
}

// putSettings: {"values": {"monitor.interval_ms": 30000, "log.level": "debug"}}
// — validated all together, stored in one transaction, applied at once.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.settingsAllowed(w, u) {
		return
	}
	var body struct {
		Values  map[string]json.RawMessage `json:"values"`
		Confirm bool                       `json:"confirm"` // for a value that changes routers by itself
	}
	if !readJSON(w, r, &body) {
		return
	}
	if len(body.Values) == 0 {
		writeError(w, http.StatusBadRequest, "values: nothing to change")
		return
	}
	next := map[string]string{}
	for k, raw := range body.Values {
		var v string
		if json.Unmarshal(raw, &v) != nil {
			var n json.Number
			if json.Unmarshal(raw, &n) != nil {
				writeError(w, http.StatusBadRequest, k+": a number or a string")
				return
			}
			v = n.String()
		}
		norm, err := config.Normalize(k, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if s.Settings.Source(k) == "env" {
			writeError(w, http.StatusConflict, k+" is set by an environment variable (or a service parameter); change it there")
			return
		}
		if keyBarred(u, k, norm) {
			writeError(w, http.StatusForbidden, k+" cannot be changed with an API key: sign in")
			return
		}
		if s.Cfg.ReadOnly && k == "ids.mode" && norm == "auto" { // it would write to routers by itself
			writeError(w, http.StatusForbidden, readOnlyText)
			return
		}
		if text := config.ConfirmText(k, norm); text != "" && !body.Confirm && s.Settings.Str(k) != norm {
			writeError(w, http.StatusBadRequest, k+"="+norm+" needs a confirmation (\"confirm\": true): "+text)
			return
		}
		if k == "auth.require_second" && norm != "off" && s.Settings.Str(k) != norm { // nobody turns on what they have not tried
			has, err := s.hasSecond(r.Context(), u.ID)
			if err != nil {
				s.internal(w, err)
				return
			}
			if !has {
				writeError(w, http.StatusConflict, "set up your own second factor first: the menu with your name, Account security")
				return
			}
		}
		if k == "ids.mode" && norm == "auto" && s.Settings.Str(k) != norm { // REVIEW R5
			why := "no login-attack watch"
			if s.IDS != nil {
				why = s.IDS.AutoReady(r.Context())
			}
			if why != "" {
				writeError(w, http.StatusConflict, why)
				return
			}
		}
		next[k] = norm
	}
	if err := s.Store.SaveSettings(r.Context(), next); err != nil {
		s.fail(w, err)
		return
	}
	keys := make([]string, 0, len(next))
	for k := range next {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var changes []string
	for _, k := range keys {
		old := s.Settings.Str(k)
		if err := s.Settings.Set(k, next[k]); err != nil {
			s.fail(w, err)
			return
		}
		if old != next[k] {
			changes = append(changes, k+": "+old+" -> "+next[k])
		}
	}
	if len(changes) > 0 {
		s.Store.Log(r.Context(), u, "settings-change", "", strings.Join(changes, "; "))
	}
	if _, set := next["ids.mode"]; set && s.IDS != nil {
		// a person set the mode - to what it is, too: the safety stop no
		// longer brings auto back by itself (attack review A14)
		s.IDS.ModeSet(r.Context())
	}
	s.settingsView(w)
}

// keyBarred: an API key never sets key to value, by a change or by a reset
// to the default — a value that changes routers by itself, and the
// login-attack settings that steer the blocking, and whether people need a
// second factor: signed in only (ADR-0005 §4, REVIEW R3; the reset: attack review A12).
func keyBarred(u *auth.User, key, value string) bool {
	return u.APIKeyID != 0 && (config.ConfirmText(key, value) != "" || strings.HasPrefix(key, "ids.") || key == "auth.require_second")
}

// resetSetting goes back to the default value — under the rules of a change
// to that value (attack review A12): whatever a PUT refuses, this refuses.
func (s *Server) resetSetting(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.settingsAllowed(w, u) {
		return
	}
	key := r.PathValue("key")
	old := s.Settings.Str(key)
	if def, ok := config.DefaultOf(key); ok {
		if keyBarred(u, key, def) {
			writeError(w, http.StatusForbidden, key+" cannot be reset with an API key: sign in")
			return
		}
		// a default that changes routers by itself cannot be confirmed here
		if text := config.ConfirmText(key, def); text != "" && old != def {
			writeError(w, http.StatusBadRequest, key+"="+def+" needs a confirmation: set it with PUT /api/settings and \"confirm\": true")
			return
		}
		if s.Cfg.ReadOnly && key == "ids.mode" && def == "auto" {
			writeError(w, http.StatusForbidden, readOnlyText)
			return
		}
	}
	if err := s.Settings.Reset(key); errors.Is(err, config.ErrFromEnv) {
		writeError(w, http.StatusConflict, key+" is set by an environment variable (or a service parameter); change it there")
		return
	} else if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Store.DeleteSetting(r.Context(), key); err != nil {
		s.fail(w, err)
		return
	}
	if cur := s.Settings.Str(key); cur != old {
		s.Store.Log(r.Context(), u, "settings-change", "", key+": "+old+" -> "+cur+" (default)")
	}
	if key == "ids.mode" && s.IDS != nil {
		s.IDS.ModeSet(r.Context())
	}
	s.settingsView(w)
}
