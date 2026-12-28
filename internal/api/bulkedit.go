package api

// Bulk edit of connection parameters (SPEC M2.4): one change for many devices
// — a new SSH port, a new polling account — written to Mayak's records only.
// Nothing is sent to a router here. The rules of a single edit hold for each
// device (scope, the checks of validateDevice; a new port or method needs the
// secrets typed in again, as they are never sent to a new address), and it is
// all or nothing: one device refused, none changed.

import (
	"fmt"
	"net/http"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

// maxBulk: more devices than a fleet has sites times a few racks; a typo in
// a script, not a plan.
const maxBulk = 500

type bulkSet struct {
	Method         *string          `json:"method"`
	SSHPort        *int             `json:"sshPort"`
	APIPort        *int             `json:"apiPort"`
	SNMPPort       *int             `json:"snmpPort"`
	Username       *string          `json:"username"`
	Password       *string          `json:"password"`
	SSHKeyID       fleet.Opt[int64] `json:"sshKeyId"` // null: the password again
	WriteUsername  *string          `json:"writeUsername"`
	WritePassword  *string          `json:"writePassword"`
	SNMPCommunity  *string          `json:"snmpCommunity"`
	PollIntervalMs fleet.Opt[int64] `json:"pollIntervalMs"`
}

// what lists the fields set, the secrets by name only.
func (b bulkSet) what() []string {
	var out []string
	if b.Method != nil {
		out = append(out, "method "+*b.Method)
	}
	for _, p := range []struct {
		f string
		v *int
	}{{"SSH port", b.SSHPort}, {"API port", b.APIPort}, {"SNMP port", b.SNMPPort}} {
		if p.v != nil {
			out = append(out, fmt.Sprintf("%s %d", p.f, *p.v))
		}
	}
	if b.Username != nil {
		out = append(out, "username "+strings.TrimSpace(*b.Username))
	}
	if b.Password != nil && *b.Password != "" {
		out = append(out, "password")
	}
	if b.SSHKeyID.Set {
		if b.SSHKeyID.Null {
			out = append(out, "sign-in by password")
		} else {
			out = append(out, fmt.Sprintf("sign-in by SSH key #%d", b.SSHKeyID.V))
		}
	}
	if b.WriteUsername != nil {
		if w := strings.TrimSpace(*b.WriteUsername); w == "" {
			out = append(out, "account for changes removed")
		} else {
			out = append(out, "account for changes "+w)
		}
	}
	if b.WritePassword != nil && *b.WritePassword != "" {
		out = append(out, "password for changes")
	}
	if b.SNMPCommunity != nil && *b.SNMPCommunity != "" {
		out = append(out, "SNMP community")
	}
	if b.PollIntervalMs.Set {
		if b.PollIntervalMs.Null {
			out = append(out, "poll interval global")
		} else {
			out = append(out, fmt.Sprintf("poll interval %d s", b.PollIntervalMs.V/1000))
		}
	}
	return out
}

func (s *Server) bulkEditDevices(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.devicesAllowed(w, u) {
		return
	}
	var body struct {
		IDs []int64 `json:"ids"`
		Set bulkSet `json:"set"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if len(body.IDs) == 0 || len(body.IDs) > maxBulk {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("ids: 1 to %d devices", maxBulk))
		return
	}
	what := body.Set.what()
	if len(what) == 0 {
		writeError(w, http.StatusBadRequest, "set: nothing to change (an empty password or community changes nothing)")
		return
	}
	if (body.Set.WriteUsername != nil || body.Set.WritePassword != nil) && !writeAccountAllowed(w, u) {
		return
	}
	ins := map[int64]fleet.DeviceInput{}
	var sites []*int64
	for _, id := range body.IDs {
		if _, dup := ins[id]; dup {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("ids: device %d twice", id))
			return
		}
		d, err := s.Store.GetDevice(r.Context(), u, id) // scope: a device not seen is not found
		if err != nil {
			s.fail(w, err)
			return
		}
		name, host := d.Name, d.Host
		in := fleet.DeviceInput{Name: &name, Host: &host, SiteID: fleet.Opt[int64]{Set: true, Null: d.SiteID == nil},
			Method: body.Set.Method, SSHPort: body.Set.SSHPort, APIPort: body.Set.APIPort, SNMPPort: body.Set.SNMPPort,
			Username: body.Set.Username, Password: body.Set.Password, SSHKeyID: body.Set.SSHKeyID, WriteUsername: body.Set.WriteUsername,
			WritePassword: body.Set.WritePassword, SNMPCommunity: body.Set.SNMPCommunity, PollIntervalMs: body.Set.PollIntervalMs}
		if d.SiteID != nil {
			in.SiteID.V = *d.SiteID
		}
		if err := s.validateDevice(r.Context(), u, &in); err != nil {
			s.fail(w, prefixed(d.Name, err))
			return
		}
		ins[id] = in
		sites = append(sites, d.SiteID)
	}
	if err := s.Store.UpdateDevices(r.Context(), ins); err != nil {
		s.fail(w, err)
		return
	}
	for id := range ins {
		s.forget(id)
	}
	s.Store.LogAt(r.Context(), u, fleet.At(sites...), "devices-bulk-edit", fmt.Sprintf("%d device(s)", len(ins)), strings.Join(what, ", "))
	writeJSON(w, http.StatusOK, map[string]any{"updated": len(ins)})
}

// prefixed names the device an input error is about.
func prefixed(name string, err error) error {
	if fe, ok := err.(*fleet.Error); ok {
		return &fleet.Error{Kind: fe.Kind, Msg: name + ": " + fe.Msg}
	}
	return err
}
