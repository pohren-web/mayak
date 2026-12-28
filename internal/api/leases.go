package api

// Static DHCP leases (SPEC M4.4, queue 127, 139): from the DHCP tab of the device
// page, pin the lease a client has, add one, change or delete one. A write like the others
// (ADR-0005): a signed-in operator, a device they see, confirm: true, the
// activity log first. No undo timer: a lease cuts nobody off from the router.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/routeros"
)

// leaseRefusals: what the router's script found, as told to the user; the
// other client or address follows.
var leaseRefusals = map[string]string{
	"no-server":   "the router has no such DHCP server",
	"client":      "this client already has a static lease: ",
	"taken":       "the address is leased to another client: ",
	"outside":     "the address is not in the network of this DHCP server",
	"no-host":     "this is the address of the network itself or its broadcast address",
	"own":         "this is an address of the router itself",
	"answers":     "somebody already uses the address without a lease: ",
	"gone":        "the client no longer has this lease: read the table again",
	"no-lease":    "the router no longer has this static lease: read the table again",
	"way":         "Mayak itself, or somebody else signed in to the router, comes from this address: without the lease the router could be lost",
	"nowhere":     "the router does not say from which address Mayak comes: a lease that could be its own is not touched",
	"unconfirmed": "the command was sent, but the router does not show the lease: read the table again",
}

func (s *Server) addLease(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in struct {
		Address string `json:"address"`
		MAC     string `json:"mac"`
		Server  string `json:"server"`
		Comment string `json:"comment"`
		Pin     bool   `json:"pin"` // the lease is there and becomes static
		Confirm bool   `json:"confirm"`
		RunAs   *runAs `json:"runAs"`
	}
	if !readJSON(w, r, &in) || !validRunAs(w, in.RunAs) {
		return
	}
	lease, why := cleanLease(in.Address, in.MAC, in.Server, in.Comment)
	if why != "" {
		writeError(w, http.StatusBadRequest, why)
		return
	}
	d, done, ok := s.commandDevice(w, r, u)
	if !ok {
		return
	}
	defer done()
	if !in.Confirm {
		writeError(w, http.StatusBadRequest, "a static lease needs confirm: true")
		return
	}
	script, what := routeros.LeaseAdd(lease), "added"
	if in.Pin {
		script, what = routeros.LeasePin(lease), "made static"
	}
	as := in.RunAs.cred()
	about := fmt.Sprintf("%s for %s on %s", lease.Address, lease.MAC, lease.Server)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute) // finished even if the tab is closed (REVIEW S1)
	defer cancel()
	if !s.sendLease(ctx, w, r, u, d, as, script, about, what) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "address": lease.Address, "mac": lease.MAC, "server": lease.Server})
}

// editLease switches a static lease off or on, gives it another address or
// comment, or deletes it (queue 139). Like addLease; the router itself refuses
// to touch the lease of the computer Mayak comes from.
func (s *Server) editLease(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in struct {
		Address string  `json:"address"` // with mac: which lease
		MAC     string  `json:"mac"`
		Action  string  `json:"action"`  // disable, enable, change, delete
		To      string  `json:"to"`      // change: its new address; "" = the same
		Comment *string `json:"comment"` // change: its new comment
		Confirm bool    `json:"confirm"`
		RunAs   *runAs  `json:"runAs"`
	}
	if !readJSON(w, r, &in) || !validRunAs(w, in.RunAs) {
		return
	}
	comment := ""
	if in.Comment != nil {
		comment = *in.Comment
	}
	lease, why := cleanLease(in.Address, in.MAC, "-", comment)
	did, known := map[string]string{routeros.LeaseDisable: "disabled", routeros.LeaseEnable: "enabled", routeros.LeaseChange: "changed", routeros.LeaseDelete: "deleted"}[in.Action]
	to := lease.Address
	if why == "" && in.To != "" {
		moved, bad := cleanLease(in.To, in.MAC, "-", "")
		to, why = moved.Address, bad
	}
	switch {
	case why != "":
	case !known:
		why = "action: disable, enable, change or delete"
	case in.Action == routeros.LeaseChange && in.Comment == nil:
		why = "change: the comment the lease shall have (empty: none), and to = its new address"
	case in.Action != routeros.LeaseChange && (in.Comment != nil || in.To != ""):
		why = "comment and to are for the action change"
	}
	if why != "" {
		writeError(w, http.StatusBadRequest, why)
		return
	}
	d, done, ok := s.commandDevice(w, r, u)
	if !ok {
		return
	}
	defer done()
	if !in.Confirm {
		writeError(w, http.StatusBadRequest, "changing a static lease needs confirm: true")
		return
	}
	about := fmt.Sprintf("%s for %s", lease.Address, lease.MAC)
	if to != lease.Address {
		about += " → " + to
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
	defer cancel()
	if s.sendLease(ctx, w, r, u, d, in.RunAs.cred(), routeros.LeaseEdit(lease, in.Action, to), about+", "+in.Action, did) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "address": to, "mac": lease.MAC})
	}
}

// sendLease sends one script of routeros/lease.go, with its entry in the
// activity log; false: it failed, and the answer is written.
func (s *Server) sendLease(ctx context.Context, w http.ResponseWriter, r *http.Request, u *auth.User, d *fleet.DeviceDetail, as poller.Cred, script, about, what string) bool {
	end, ok := s.begin(w, r, u, d, "dhcp-lease", about+asNote(as))
	if !ok {
		return false
	}
	out, err := s.Exec.Exec(ctx, fleet.TargetOf(&d.Device), as, script)
	for _, area := range []string{"dhcp", "bridge", "find"} { // read before the change, whatever came of it
		s.configCache.Delete(strconv.FormatInt(d.ID, 10) + "/" + area)
	}
	if err == nil && !routeros.LeaseDone(out) {
		err = errors.New("unexpected answer of the router: read the table again")
	}
	if err != nil {
		var ce *poller.CommandError
		if errors.As(err, &ce) {
			if word, of := routeros.LeaseProblem(ce.Line); leaseRefusals[word] != "" {
				did := "not done: "
				if word == "unconfirmed" { // it was sent, and what came of it is not known
					did = "not confirmed: "
				}
				end(about + ": " + did + leaseRefusals[word] + of + asNote(as))
				writeError(w, http.StatusConflict, leaseRefusals[word]+of)
				return false
			}
		}
		end(about + ": failed: " + err.Error() + asNote(as))
		s.commandFailed(w, err)
		return false
	}
	end(about + ": " + what + asNote(as))
	return true
}

// cleanLease: the fields as they go to the router, or what is wrong with them.
func cleanLease(address, mac, server, comment string) (routeros.Lease, string) {
	a, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil || !a.Is4() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
		return routeros.Lease{}, "address: an IPv4 address"
	}
	m, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(m) != 6 || m[0]&1 != 0 || m.String() == "00:00:00:00:00:00" {
		return routeros.Lease{}, "mac: the MAC address of one device, like 02:00:5E:10:00:01"
	}
	text := func(s string, max int) bool {
		return utf8.RuneCountInString(s) <= max && !strings.ContainsFunc(s, unicode.IsControl)
	}
	server, comment = strings.TrimSpace(server), strings.TrimSpace(comment)
	if server == "" || !text(server, 64) {
		return routeros.Lease{}, "server: the name of a DHCP server of the router"
	}
	if !text(comment, 200) {
		return routeros.Lease{}, "comment: one line of up to 200 characters"
	}
	return routeros.Lease{Address: a.String(), MAC: strings.ToUpper(m.String()), Server: server, Comment: comment}, ""
}
