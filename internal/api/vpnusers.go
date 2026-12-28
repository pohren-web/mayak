package api

import (
	"net/http"
	"strings"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

// vpnRecent: who used an old VPN within this time still needs it.
const vpnRecent = 30 * 24 * time.Hour

// vpnStale: a list read longer ago says nothing of who came in since.
const vpnStale = 24 * time.Hour

// vpnUsers (queue 183): the names of people, so for admins, as the text of
// the configuration they are in.
func (s *Server) vpnUsers(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !mayReadBackups(w, u) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, ok := query(w, r); !ok {
		return
	}
	if _, err := s.Store.GetDevice(r.Context(), u, id); err != nil {
		s.fail(w, err)
		return
	}
	s.writeVPNUsers(w, r, u, id)
}

type vpnUserView struct {
	fleet.VPNUser
	WireGuard *wgSeen `json:"wireguard"` // nil: no client of that name on the router
}

type wgSeen struct {
	Up     bool   `json:"up"`
	SeenAt *int64 `json:"seenAt"` // epoch ms, the last handshake; nil: none since the router started
}

// wireGuardOf: the clients of that name (somebody has a phone and a laptop:
// the one seen last counts).
func wireGuardOf(st *fleet.RouterState, name string) *wgSeen {
	if st == nil || st.TunnelsAt == nil {
		return nil
	}
	var out *wgSeen
	for _, x := range st.Tunnels {
		if x.Kind != "wireguard" || !strings.EqualFold(strings.TrimSpace(x.Name), name) {
			continue
		}
		if out == nil {
			out = &wgSeen{}
		}
		out.Up = out.Up || x.Up
		if x.HandshakeS != nil {
			if at := *st.TunnelsAt - *x.HandshakeS*1000; out.SeenAt == nil || at > *out.SeenAt {
				out.SeenAt = &at
			}
		}
	}
	return out
}

func (s *Server) writeVPNUsers(w http.ResponseWriter, r *http.Request, u *auth.User, id int64) {
	all, err := s.Store.VPNUsers(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	// queue 200: a WireGuard client with the name of the person, as the wizard
	// makes it: has it connected?
	st, err := s.Store.RouterState(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	users := []vpnUserView{}
	for _, x := range all[id] {
		users = append(users, vpnUserView{VPNUser: x, WireGuard: wireGuardOf(st, x.Name)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users, "recentDays": int(vpnRecent / (24 * time.Hour))})
}

// putVPNUser marks one as moved to a new VPN, or takes the mark back (queue
// 185). The mark is Mayak's own: nothing goes to the router.
func (s *Server) putVPNUser(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !u.ManagesDevices() {
		writeError(w, http.StatusForbidden, "only admins mark who has a new VPN")
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var in struct {
		Name  string `json:"name"`
		Moved *bool  `json:"moved"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Name == "" || in.Moved == nil {
		writeError(w, http.StatusBadRequest, "name and moved are needed")
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Store.SetVPNMoved(r.Context(), id, in.Name, u.Username, *in.Moved); err != nil {
		s.fail(w, err)
		return
	}
	// without the name: more people read the activity log than may see it
	what := "a user of the old VPN marked as moved"
	if !*in.Moved {
		what = "a user of the old VPN no longer marked as moved"
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "vpn-moved", d.Name, what)
	s.writeVPNUsers(w, r, u, id)
}
