package api

// Users and API keys — superadmin only (SPEC M1.1, M1.3, M1.5, M1.9, M14).
// Every change is in the activity log; a change of role or scope closes the
// user's live updates so they reconnect under the new rules.

import (
	"net/http"
	"strconv"
	"strings"

	"mayak/internal/auth"
)

func (s *Server) superadmin(w http.ResponseWriter, u *auth.User) bool {
	if u.Role != "superadmin" {
		writeError(w, http.StatusForbidden, "only a superadmin manages users and API keys")
		return false
	}
	return true
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.superadmin(w, u) {
		return
	}
	list, err := s.Auth.ListUsers(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) userByID(w http.ResponseWriter, r *http.Request, id int64) (*auth.UserInfo, bool) {
	list, err := s.Auth.ListUsers(r.Context())
	if err != nil {
		s.fail(w, err)
		return nil, false
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], true
		}
	}
	writeError(w, http.StatusNotFound, "not found")
	return nil, false
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.superadmin(w, u) {
		return
	}
	var in auth.UserInput
	if !readJSON(w, r, &in) {
		return
	}
	id, err := s.Auth.CreateUser(r.Context(), in)
	if err != nil {
		s.fail(w, err)
		return
	}
	detail := "role " + *in.Role
	if in.Kiosk != nil && *in.Kiosk {
		detail += ", kiosk"
	}
	s.Store.Log(r.Context(), u, "user-create", *in.Username, detail)
	if info, ok := s.userByID(w, r, id); ok {
		writeJSON(w, http.StatusCreated, info)
	}
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.superadmin(w, u) {
		return
	}
	var in auth.UserInput
	if !readJSON(w, r, &in) {
		return
	}
	before, ok := s.userByID(w, r, id)
	if !ok {
		return
	}
	keys, err := s.Auth.UpdateUser(r.Context(), id, in)
	if err != nil {
		s.fail(w, err)
		return
	}
	after, ok := s.userByID(w, r, id)
	if !ok {
		return
	}
	var what []string
	if after.Role != before.Role {
		what = append(what, "role "+before.Role+" -> "+after.Role)
	}
	if after.AllSites != before.AllSites || !sameIDs(after.SiteIDs, before.SiteIDs) {
		what = append(what, "sites "+scopeText(before)+" -> "+scopeText(after))
	}
	if after.Kiosk != before.Kiosk { // SPEC M16.10: its sessions were ended
		if after.Kiosk {
			what = append(what, "kiosk on (sessions ended)")
		} else {
			what = append(what, "kiosk off (sessions ended)")
		}
	}
	if len(keys) > 0 {
		what = append(what, "API keys revoked: "+strings.Join(keys, ", "))
	}
	if len(what) > 0 {
		s.Hub.Drop(0, id) // close their live updates: they reconnect under the new rules
	}
	s.Store.Log(r.Context(), u, "user-update", after.Username, strings.Join(what, "; "))
	writeJSON(w, http.StatusOK, after)
}

func sameIDs(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func scopeText(u *auth.UserInfo) string {
	if u.AllSites {
		return "all"
	}
	ids := make([]string, len(u.SiteIDs))
	for i, id := range u.SiteIDs {
		ids[i] = strconv.FormatInt(id, 10)
	}
	return "[" + strings.Join(ids, ",") + "]"
}

func (s *Server) resetUserPassword(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.superadmin(w, u) {
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	target, ok := s.userByID(w, r, id)
	if !ok {
		return
	}
	if id == u.ID {
		writeError(w, http.StatusConflict, "change your own password with your current one (POST /api/auth/password)")
		return
	}
	if err := s.Auth.ResetPassword(r.Context(), id, body.Password); err != nil {
		s.fail(w, err)
		return
	}
	s.Hub.Drop(0, id) // close their live updates: they reconnect under the new rules
	s.Store.Log(r.Context(), u, "user-password-reset", target.Username, "must choose a new one at the next sign-in")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) signOutUser(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.superadmin(w, u) {
		return
	}
	target, ok := s.userByID(w, r, id)
	if !ok {
		return
	}
	if err := s.Auth.SignOutUser(r.Context(), id); err != nil {
		s.fail(w, err)
		return
	}
	s.Hub.Drop(0, id) // close their live updates: they reconnect under the new rules
	s.Store.Log(r.Context(), u, "user-sign-out", target.Username, strconv.Itoa(target.Sessions)+" session(s)")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.superadmin(w, u) {
		return
	}
	if id == u.ID {
		writeError(w, http.StatusConflict, "you cannot delete your own account")
		return
	}
	target, ok := s.userByID(w, r, id)
	if !ok {
		return
	}
	keys, err := s.Auth.DeleteUser(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	detail := ""
	if len(keys) > 0 {
		detail = "API keys revoked with the account: " + strings.Join(keys, ", ")
	}
	s.Hub.Drop(0, id) // close their live updates: they reconnect under the new rules
	s.Store.Log(r.Context(), u, "user-delete", target.Username, detail)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- API keys ----------------------------------------------------------------

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.superadmin(w, u) {
		return
	}
	list, err := s.Auth.ListAPIKeys(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) createKey(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.superadmin(w, u) {
		return
	}
	var in auth.KeyInput
	if !readJSON(w, r, &in) {
		return
	}
	token, id, err := s.Auth.CreateAPIKey(r.Context(), in, u.Username)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "apikey-create", strings.TrimSpace(*in.Name), "role "+*in.Role)
	list, err := s.Auth.ListAPIKeys(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, k := range list {
		if k.ID == id {
			writeJSON(w, http.StatusCreated, map[string]any{"key": token, "apiKey": k})
			return
		}
	}
	writeError(w, http.StatusNotFound, "not found")
}

func (s *Server) deleteKey(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.superadmin(w, u) {
		return
	}
	name, err := s.Auth.DeleteAPIKey(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "apikey-delete", name, "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
