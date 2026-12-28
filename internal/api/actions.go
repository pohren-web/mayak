package api

// Device actions that go to the router (SPEC M4.3, M4.12, ADR-0005): reboot,
// update check, enabling and disabling IP services. Every one: a signed-in
// person (not an API key), operator or higher, a device the user sees and
// that can take commands, the account stored with the device or a run-as
// account for this action only, and an activity-log entry. What changes the
// router needs confirm: true.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/routeros"
	"mayak/internal/updates"
)

type runAs struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (a *runAs) cred() poller.Cred {
	if a == nil || strings.TrimSpace(a.Username) == "" {
		return poller.Cred{}
	}
	return poller.Cred{Username: strings.TrimSpace(a.Username), Password: a.Password}
}

// asNote: " as <user>" for the activity log when a run-as account was used.
func asNote(c poller.Cred) string {
	if c.Username == "" {
		return ""
	}
	return " (as " + c.Username + ")"
}

func validRunAs(w http.ResponseWriter, a *runAs) bool {
	if a == nil || strings.TrimSpace(a.Username) == "" {
		return true
	}
	if len(a.Username) > 64 || strings.ContainsAny(a.Username, "\"\\\r\n") || a.Password == "" || len(a.Password) > 256 {
		writeError(w, http.StatusBadRequest, "run-as: a user name (up to 64 characters) and its password")
		return false
	}
	return true
}

// commandDevice: the checks every write to one device starts with. The device
// is held until done is called: no run and no other write goes to it.
func (s *Server) commandDevice(w http.ResponseWriter, r *http.Request, u *auth.User) (_ *fleet.DeviceDetail, done func(), _ bool) {
	id, ok := pathID(w, r, "id")
	if !ok || !sessionOnly(w, u) {
		return nil, nil, false
	}
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "forbidden")
		return nil, nil, false
	}
	if s.Exec == nil {
		s.noWrites(w)
		return nil, nil, false
	}
	if _, err := s.Store.GetDevice(r.Context(), u, id); err != nil { // before it is held: only one's own devices
		s.fail(w, err)
		return nil, nil, false
	}
	done, free := s.Runner.Claim(id)
	if !free {
		writeError(w, http.StatusConflict, "the device is in a run right now (commands or an upgrade): wait for it")
		return nil, nil, false
	}
	d, err := s.Store.DeviceDetail(r.Context(), u, id)
	if err != nil {
		done()
		s.fail(w, err)
		return nil, nil, false
	}
	if why := poller.Refusal(&d.Device, s.Live); why != "" {
		done()
		writeError(w, http.StatusConflict, why)
		return nil, nil, false
	}
	return d, done, true
}

// begin puts a write to d into the activity log before it is sent; end says
// what came of it. No entry, no write (independent audit I6).
func (s *Server) begin(w http.ResponseWriter, r *http.Request, u *auth.User, d *fleet.DeviceDetail, action, what string) (end func(detail string), ok bool) {
	end, err := s.Store.LogStart(r.Context(), u, fleet.At(d.SiteID), action, d.Name, what)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "nothing was sent: the activity log could not be written")
		return nil, false
	}
	return end, true
}

// commandFailed answers a failed command: the router refused it (422), or it
// never reached the router / the connection broke (502).
func (s *Server) commandFailed(w http.ResponseWriter, err error) {
	var ce *poller.CommandError
	if errors.As(err, &ce) {
		writeError(w, http.StatusUnprocessableEntity, "the router refused: "+ce.Line)
		return
	}
	writeError(w, http.StatusBadGateway, err.Error())
}

func (s *Server) rebootDevice(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in struct {
		Confirm bool   `json:"confirm"`
		RunAs   *runAs `json:"runAs"`
	}
	if !readJSON(w, r, &in) || !validRunAs(w, in.RunAs) {
		return
	}
	d, done, ok := s.commandDevice(w, r, u)
	if !ok {
		return
	}
	defer done()
	if !in.Confirm {
		writeError(w, http.StatusBadRequest, "a reboot needs confirm: true")
		return
	}
	as := in.RunAs.cred()
	// not cut short by the request: a closed tab must not leave a reboot
	// half sent and read as done
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
	defer cancel()
	end, ok := s.begin(w, r, u, d, "device-reboot", "a reboot"+asNote(as))
	if !ok {
		return
	}
	_, err := s.Exec.Exec(ctx, fleet.TargetOf(&d.Device), as, "/system reboot")
	switch rebootOutcome(err, ctx.Err()) {
	case rebootFailed:
		end("failed: " + err.Error() + asNote(as))
		s.commandFailed(w, err)
		return
	case rebootUnconfirmed:
		s.Reboots.Expect(u, d.ID, d.Name)
		end("sent, no answer in time: not confirmed" + asNote(as))
		writeError(w, http.StatusGatewayTimeout, "the reboot was sent, but the router did not answer in time: whether it reboots shows in its uptime")
		return
	}
	s.Reboots.Expect(u, d.ID, d.Name) // confirmed (or not) by the next polls: device-reboot-confirmed
	end("rebooting" + asNote(as))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type rebootResult int

const (
	rebootSent        rebootResult = iota // the router closed the connection, as a reboot does
	rebootUnconfirmed                     // sent, but no answer in time: it may or may not reboot
	rebootFailed                          // never reached the router, or the router refused
)

func (r rebootResult) String() string {
	return [...]string{"sent", "unconfirmed", "failed"}[r]
}

// rebootOutcome (REVIEW R14): a reboot drops the connection, so ErrLost is
// what success looks like — but not when the time ran out: then nothing
// says the router got as far as rebooting.
func rebootOutcome(err, ctxErr error) rebootResult {
	switch {
	case err == nil:
		return rebootSent
	case !errors.Is(err, poller.ErrLost):
		return rebootFailed
	case errors.Is(ctxErr, context.DeadlineExceeded):
		return rebootUnconfirmed
	}
	return rebootSent
}

func (s *Server) checkUpdates(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in struct {
		RunAs *runAs `json:"runAs"`
	}
	if !readJSON(w, r, &in) || !validRunAs(w, in.RunAs) {
		return
	}
	d, done, ok := s.commandDevice(w, r, u)
	if !ok {
		return
	}
	defer done()
	as := in.RunAs.cred()
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	end, ok := s.begin(w, r, u, d, "device-check-updates", "an update check"+asNote(as))
	if !ok {
		return
	}
	out, err := s.Exec.Exec(ctx, fleet.TargetOf(&d.Device), as, "/system package update check-for-updates")
	if err != nil {
		end("failed: " + err.Error() + asNote(as))
		s.commandFailed(w, err)
		return
	}
	res := routeros.UpdateCheckFromText(out)
	if res.Status == "" && res.Latest == "" {
		end("no answer" + asNote(as))
		writeError(w, http.StatusBadGateway, "the router gave no update status")
		return
	}
	end(fmt.Sprintf("%s → %s: %s%s", res.Installed, res.Latest, res.Status, asNote(as)))
	if err := s.Store.SetUpdateCheck(r.Context(), d.ID, res.Latest, res.Status); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channel": res.Channel, "installed": res.Installed, "latest": res.Latest, "status": res.Status})
}

var serviceName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// managementService: the IP service Mayak reaches the router through —
// never disabled from here (SPEC M4.3).
func managementService(d *fleet.Device) string {
	switch {
	case d.Method == "rest" && d.APIPort == 80:
		return "www"
	case d.Method == "rest":
		return "www-ssl"
	default:
		return "ssh"
	}
}

// protectedService: why Mayak never disables this service from here ("" =
// it may). Besides the one it polls and writes through, ssh is needed on
// every router that takes commands — REST ones too: configuration backups
// are an /export over SSH, and an upgrade starts with one (REVIEW R13).
func protectedService(d *fleet.Device, name string) string {
	switch {
	case name == managementService(d):
		return fmt.Sprintf("Mayak reaches this router through %s: disabling it would cut the router off", name)
	case name == "ssh":
		return "Mayak needs ssh on this router for configuration backups and the backup before an upgrade: disabling it would break both"
	}
	return ""
}

func (s *Server) setService(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in struct {
		Disabled *bool  `json:"disabled"`
		Confirm  bool   `json:"confirm"`
		RunAs    *runAs `json:"runAs"`
	}
	if !readJSON(w, r, &in) || !validRunAs(w, in.RunAs) {
		return
	}
	name := r.PathValue("name")
	if !serviceName.MatchString(name) || in.Disabled == nil {
		writeError(w, http.StatusBadRequest, "a service name and disabled: true or false")
		return
	}
	d, done, ok := s.commandDevice(w, r, u)
	if !ok {
		return
	}
	defer done()
	var known *fleet.ServiceSnap
	for i := range d.Services {
		if d.Services[i].Name == name {
			known = &d.Services[i]
		}
	}
	if known == nil {
		writeError(w, http.StatusNotFound, "the router has no such service (as last read)")
		return
	}
	if why := protectedService(&d.Device, name); *in.Disabled && why != "" {
		writeError(w, http.StatusConflict, why)
		return
	}
	if !in.Confirm {
		writeError(w, http.StatusBadRequest, "changing a service needs confirm: true")
		return
	}
	as := in.RunAs.cred()
	verb, flag := "enable", "no"
	if *in.Disabled {
		verb, flag = "disable", "yes"
	}
	t := fleet.TargetOf(&d.Device)
	// not cut short by the request (REVIEW S1): the command, the read-back and
	// what is stored after it finish even if the tab is closed
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
	defer cancel()
	cmd := fmt.Sprintf(`/ip service set [find where name="%s" and !dynamic] disabled=%s`, name, flag)
	end, ok := s.begin(w, r, u, d, "service-"+verb, name+asNote(as))
	if !ok {
		return
	}
	if _, err := s.Exec.Exec(ctx, t, as, cmd); err != nil {
		end(name + ": failed: " + err.Error() + asNote(as))
		s.commandFailed(w, err)
		return
	}
	// read back what the router has now: the page shows its answer, and a
	// change that did not take is reported
	out, err := s.Exec.Exec(ctx, t, as, ":put [/ip service print as-value]")
	var now []fleet.ServiceSnap
	if err == nil {
		for _, sv := range routeros.ServicesFromRecords(routeros.ParseAsValue(out)) {
			now = append(now, fleet.ServiceSnap{Name: sv.Name, Port: sv.Port, Disabled: sv.Disabled, Allowed: sv.From})
		}
	}
	applied := false
	for _, sv := range now {
		if sv.Name == name && sv.Disabled == *in.Disabled {
			applied = true
		}
	}
	if applied {
		end(name + asNote(as))
	} else {
		end(name + ": sent, but not confirmed by the router" + asNote(as))
	}
	if len(now) > 0 {
		if err := s.Store.SetServices(ctx, d.ID, now); err != nil {
			s.internal(w, err)
			return
		}
	}
	if !applied {
		writeError(w, http.StatusBadGateway, "the command was sent, but reading the services back did not confirm the change")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "services": now})
}

// setChannel: the update channel of a router (SPEC M6.9) — what it installs
// from. Read back from the router and kept with the one before (undo). A
// channel whose latest version is older than the installed one only means no
// upgrade until it passes it: never a downgrade.
func (s *Server) setChannel(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in struct {
		Channel string `json:"channel"`
		Confirm bool   `json:"confirm"`
		RunAs   *runAs `json:"runAs"`
	}
	if !readJSON(w, r, &in) || !validRunAs(w, in.RunAs) {
		return
	}
	if !slices.Contains(updates.Channels, in.Channel) {
		writeError(w, http.StatusBadRequest, "channel: stable, long-term, testing or development")
		return
	}
	d, done, ok := s.commandDevice(w, r, u)
	if !ok {
		return
	}
	defer done()
	old := fleet.ChannelOf(&d.Device)
	if old == in.Channel {
		writeError(w, http.StatusConflict, "the router is on "+old+" already")
		return
	}
	if !in.Confirm {
		writeError(w, http.StatusBadRequest, "changing the channel needs confirm: true")
		return
	}
	as := in.RunAs.cred()
	t := fleet.TargetOf(&d.Device)
	// not cut short by the request (REVIEW S1): with the channel changed on the
	// router, the old one must still be stored for undo
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
	defer cancel()
	end, ok := s.begin(w, r, u, d, "channel-change", fmt.Sprintf("%s → %s%s", old, in.Channel, asNote(as)))
	if !ok {
		return
	}
	if _, err := s.Exec.Exec(ctx, t, as, "/system package update set channel="+in.Channel); err != nil {
		end(fmt.Sprintf("%s → %s: failed: %v%s", old, in.Channel, err, asNote(as)))
		s.commandFailed(w, err)
		return
	}
	out, err := s.Exec.Exec(ctx, t, as, ":put [/system package update get channel]")
	now := strings.TrimSpace(out)
	if err != nil || now != in.Channel {
		end(fmt.Sprintf("%s → %s: sent, not confirmed (%q)%s", old, in.Channel, now, asNote(as)))
		writeError(w, http.StatusBadGateway, "the command was sent, but the router did not confirm the new channel")
		return
	}
	end(fmt.Sprintf("%s → %s%s", old, now, asNote(as)))
	if err := s.Store.SetUpdateChannel(ctx, d.ID, now, old); err != nil {
		s.internal(w, err)
		return
	}
	resp := map[string]any{"channel": now, "previous": old}
	if latest, err := s.Store.LatestByChannel(r.Context()); err == nil {
		resp["latest"] = latest[now]
		if l := latest[now]; l != "" && d.RouterOS != nil && routeros.CompareVersions(l, *d.RouterOS) < 0 {
			resp["note"] = fmt.Sprintf("%s's latest (%s) is older than the installed %s: no upgrade until %s passes it — never a downgrade", now, l, *d.RouterOS, now)
		}
	}
	writeJSON(w, http.StatusOK, resp)
}
