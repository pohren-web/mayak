package api

// SSH keys Mayak signs in to routers with (queue 118). Mayak makes the pair
// and shows the public part; an admin installs that on the routers by hand -
// Mayak never does. The private part is encrypted and never answered. Which
// device uses which key: DeviceInput.SSHKeyID.

import (
	"net/http"
	"regexp"
	"strings"

	"mayak/internal/auth"
)

// sshKeysAllowed: a key opens every router it is installed on, whatever the
// site.
func (s *Server) sshKeysAllowed(w http.ResponseWriter, u *auth.User) bool {
	if !u.ManagesSites() {
		writeError(w, http.StatusForbidden, "only a superadmin or an admin of all sites manages SSH keys")
		return false
	}
	return true
}

func (s *Server) listSSHKeys(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.sshKeysAllowed(w, u) {
		return
	}
	list, err := s.Store.SSHKeys(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": list})
}

var sshKeyNameRE = regexp.MustCompile(`^[\p{L}\p{N} ._-]{1,40}$`)

func (s *Server) createSSHKey(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !sessionOnly(w, u) || !s.sshKeysAllowed(w, u) {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if !sshKeyNameRE.MatchString(body.Name) {
		writeError(w, http.StatusBadRequest, "name: 1 to 40 letters, digits, spaces and . _ -")
		return
	}
	k, err := s.Store.CreateSSHKey(r.Context(), body.Name, u.Username)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, nil, "ssh-key-create", k.Name, k.Fingerprint)
	writeJSON(w, http.StatusCreated, k)
}

func (s *Server) deleteSSHKey(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !sessionOnly(w, u) || !s.sshKeysAllowed(w, u) {
		return
	}
	name, err := s.Store.DeleteSSHKey(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, nil, "ssh-key-delete", name, "")
	w.WriteHeader(http.StatusNoContent)
}
