package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// fail maps data-layer errors to HTTP; anything unexpected is a generic 500.
func (s *Server) fail(w http.ResponseWriter, err error) {
	var ae *auth.InputError
	if errors.As(err, &ae) {
		status := map[error]int{auth.ErrNotFound: 404, auth.ErrConflict: 409, auth.ErrBadInput: 400}[ae.Kind]
		writeError(w, status, ae.Msg)
		return
	}
	var fe *fleet.Error
	if errors.As(err, &fe) {
		status := map[error]int{fleet.ErrNotFound: 404, fleet.ErrForbidden: 403, fleet.ErrConflict: 409, fleet.ErrInvalid: 400}[fe.Kind]
		if status == 0 {
			status = 400
		}
		writeError(w, status, fe.Msg)
		return
	}
	s.internal(w, err)
}

func invalid(format string, a ...any) error {
	return &fleet.Error{Kind: fleet.ErrInvalid, Msg: fmt.Sprintf(format, a...)}
}

// query returns the allowed query parameters; unknown or repeated ones are a
// 400 (REVIEW SEC-12: `?q[a]=1` used to crash the Node handler).
func query(w http.ResponseWriter, r *http.Request, allowed ...string) (map[string]string, bool) {
	out := map[string]string{}
	for k, v := range r.URL.Query() {
		ok := false
		for _, a := range allowed {
			ok = ok || a == k
		}
		if !ok {
			writeError(w, http.StatusBadRequest, "unknown query parameter "+strconv.Quote(k))
			return nil, false
		}
		if len(v) != 1 {
			writeError(w, http.StatusBadRequest, "query parameter "+strconv.Quote(k)+" given more than once")
			return nil, false
		}
		out[k] = v[0]
	}
	return out, true
}

func pathID(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "not found")
		return 0, false
	}
	return id, true
}

var (
	hostRe = regexp.MustCompile(`^[A-Za-z0-9._:%\-\[\]]+$`)
	tokRe  = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
)

func checkLen(field string, p *string, max int, required bool) error {
	if p == nil {
		if required {
			return invalid("%s required", field)
		}
		return nil
	}
	v := strings.TrimSpace(*p)
	if required && v == "" {
		return invalid("%s required", field)
	}
	if len([]rune(v)) > max {
		return invalid("%s is longer than %d characters", field, max)
	}
	return nil
}

// validateDevice: name and host are required on create and on update; every
// other field is optional (absent = default / unchanged).
func (s *Server) validateDevice(ctx context.Context, u *auth.User, in *fleet.DeviceInput) error {
	in.Source, in.Signed = vouches(u), u.APIKeyID == 0
	if in.Name == nil || in.Host == nil || strings.TrimSpace(*in.Name) == "" || strings.TrimSpace(*in.Host) == "" {
		return invalid("name and host required")
	}
	for _, c := range []struct {
		f   string
		p   *string
		max int
	}{{"name", in.Name, 100}, {"host", in.Host, 253}, {"username", in.Username, 64}, {"password", in.Password, 256},
		{"writeUsername", in.WriteUsername, 64}, {"writePassword", in.WritePassword, 256},
		{"snmpCommunity", in.SNMPCommunity, 256}, {"notes", in.Notes, 2000}} {
		if err := checkLen(c.f, c.p, c.max, false); err != nil {
			return err
		}
	}
	if in.WritePassword != nil && *in.WritePassword != "" && (in.WriteUsername == nil || strings.TrimSpace(*in.WriteUsername) == "") {
		return invalid("writePassword needs writeUsername")
	}
	if !hostRe.MatchString(strings.TrimSpace(*in.Host)) {
		return invalid("host must be an IP address or a DNS name")
	}
	if in.Host2 != nil && strings.TrimSpace(*in.Host2) != "" { // SPEC M17.8
		h2 := strings.TrimSpace(*in.Host2)
		switch {
		case len(h2) > 253 || !hostRe.MatchString(h2):
			return invalid("host2 must be an IP address or a DNS name")
		case strings.EqualFold(h2, strings.TrimSpace(*in.Host)):
			return invalid("host2 is the first address again")
		case in.Method != nil && *in.Method == "snmp":
			return invalid("host2: SNMP has no identity to check at a second address (SSH or REST only)")
		}
		*in.Host2 = h2
	}
	if in.Role != nil && *in.Role != "" && !fleet.ValidRole(*in.Role) {
		return invalid("role must be router, switch or ap (empty: told from the model)")
	}
	if in.Method != nil && *in.Method != "ssh" && *in.Method != "rest" && *in.Method != "snmp" {
		return invalid("method must be ssh, rest or snmp")
	}
	if in.SSHKeyID.Set && !in.SSHKeyID.Null { // who may choose one: fleet.keyRules
		keys, err := s.Store.SSHKeys(ctx)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(keys, func(k fleet.SSHKey) bool { return k.ID == in.SSHKeyID.V }) {
			return invalid("sshKeyId: no such key")
		}
	}
	for _, p := range []struct {
		f string
		v *int
	}{{"sshPort", in.SSHPort}, {"apiPort", in.APIPort}, {"snmpPort", in.SNMPPort}} {
		if p.v != nil && (*p.v < 1 || *p.v > 65535) {
			return invalid("%s must be 1..65535", p.f)
		}
	}
	if in.PollIntervalMs.Set && !in.PollIntervalMs.Null && (in.PollIntervalMs.V < 10000 || in.PollIntervalMs.V > 86400000) {
		return invalid("pollIntervalMs must be 10000..86400000 or null")
	}
	if in.Tags != nil {
		if len(*in.Tags) > 20 {
			return invalid("at most 20 tags")
		}
		seen := map[string]bool{}
		clean := []string{}
		for _, t := range *in.Tags {
			t = strings.TrimSpace(t)
			if t == "" || len([]rune(t)) > 40 || strings.Contains(t, ",") {
				return invalid("tags must be 1..40 characters without commas")
			}
			if !seen[t] {
				seen[t] = true
				clean = append(clean, t)
			}
		}
		*in.Tags = clean
	}
	if in.Thresholds != nil {
		lists := 0
		for metric, v := range *in.Thresholds {
			if name, ok := strings.CutPrefix(metric, fleet.ListPrefix); ok { // SPEC M17.6: an address list of its own
				if !fleet.ListNameRE.MatchString(name) {
					return invalid("thresholds.%s: a list name of letters, digits and _ . : - (at most 64)", metric)
				}
				if v < 0 || v > 10000000 {
					return invalid("thresholds.%s: 0 (not counted on this device) to 10000000", metric)
				}
				if lists++; lists > fleet.MaxDeviceLists {
					return invalid("thresholds: at most %d address lists of its own", fleet.MaxDeviceLists)
				}
				continue
			}
			known := false
			for _, m := range fleet.AlertMetrics {
				if m.Name == metric {
					known = true
					if v < 0 || v > m.Max {
						return invalid("thresholds.%s: 0 (off) to %d", metric, m.Max)
					}
				}
			}
			for _, m := range fleet.StateMetrics { // queue 63, 65
				if m.Name == metric {
					known = true
					if v < 0 || v > m.Max {
						return invalid("thresholds.%s: 0 (off) to %d", metric, m.Max)
					}
				}
			}
			for _, m := range fleet.LinkMetrics { // queue 92
				if m.Name == metric {
					known = true
					if v < 0 || v > m.Max {
						return invalid("thresholds.%s: 0 (off) to %d", metric, m.Max)
					}
				}
			}
			if !known {
				return invalid("thresholds: %q is not cpu, memory, temperature, storage, bad-blocks, clock, pool, uplink-loss, uplink-rtt, uplink-jitter or addrlist:<list>", metric)
			}
		}
	}
	if in.PoweredBy.Set && !in.PoweredBy.Null {
		if _, err := s.Store.GetDevice(ctx, u, in.PoweredBy.V); err != nil {
			return invalid("poweredBy: no device %d that you see", in.PoweredBy.V)
		}
	}
	if in.SiteID.Set {
		site := in.SiteRef()
		if site != nil && !s.Store.SiteExists(ctx, *site) {
			return invalid("unknown site %d", *site)
		}
		if !u.CanAccessSite(site) {
			return &fleet.Error{Kind: fleet.ErrForbidden, Msg: "forbidden site"}
		}
	} else if !u.CanAccessSite(nil) {
		return &fleet.Error{Kind: fleet.ErrForbidden, Msg: "forbidden site"}
	}
	return nil
}

// ---- sites ---------------------------------------------------------------------

func (s *Server) listSites(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	sites, err := s.Store.ListSites(r.Context(), u)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sites)
}

func (s *Server) readSite(w http.ResponseWriter, r *http.Request) (fleet.SiteInput, bool) {
	var in fleet.SiteInput
	if !readJSON(w, r, &in) {
		return in, false
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		writeError(w, http.StatusBadRequest, "name required")
		return in, false
	}
	for _, c := range []struct {
		f   string
		p   *string
		max int
	}{{"name", &in.Name, 100}, {"location", in.Location.V, 200}, {"description", in.Description.V, 1000}} {
		if err := checkLen(c.f, c.p, c.max, false); err != nil {
			s.fail(w, err)
			return in, false
		}
	}
	return in, true
}

func (s *Server) sitesAllowed(w http.ResponseWriter, u *auth.User) bool {
	if !u.ManagesSites() {
		writeError(w, http.StatusForbidden, "only a superadmin or an unrestricted admin manages sites")
		return false
	}
	return true
}

func (s *Server) createSite(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.sitesAllowed(w, u) {
		return
	}
	in, ok := s.readSite(w, r)
	if !ok {
		return
	}
	site, err := s.Store.CreateSite(r.Context(), in)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(&site.ID), "site-create", site.Name, "")
	writeJSON(w, http.StatusCreated, site)
}

func (s *Server) updateSite(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.sitesAllowed(w, u) {
		return
	}
	in, ok := s.readSite(w, r)
	if !ok {
		return
	}
	before, err := s.Store.GetSite(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	site, err := s.Store.UpdateSite(r.Context(), id, in)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(&site.ID), "site-update", site.Name, fleet.SiteChanges(before, site))
	writeJSON(w, http.StatusOK, site)
}

func (s *Server) deleteSite(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.sitesAllowed(w, u) {
		return
	}
	site, err := s.Store.DeleteSite(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(&site.ID), "site-delete", site.Name, "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- devices -------------------------------------------------------------------

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "site", "status", "tag", "q", "role")
	if !ok {
		return
	}
	dq := fleet.DeviceQuery{Status: q["status"], Tag: q["tag"], Q: q["q"]}
	switch site := q["site"]; site {
	case "":
	case "none":
		dq.SiteNone = true
	default:
		id, err := strconv.ParseInt(site, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "site must be a site id or none")
			return
		}
		dq.Site = &id
	}
	list, err := s.Store.ListDevices(r.Context(), u, dq)
	if err != nil {
		s.fail(w, err)
		return
	}
	if role := q["role"]; role != "" { // told from the model unless set by hand: not a column to filter in SQL
		if !fleet.ValidRole(role) {
			writeError(w, http.StatusBadRequest, "role must be router, switch or ap")
			return
		}
		kept := list[:0]
		for _, d := range list {
			if d.Role == role {
				kept = append(kept, d)
			}
		}
		list = kept
	}
	counts := cveCounts{}
	for i := range list {
		list[i].CVEs, list[i].CVEMax = s.cveCount(r.Context(), counts, list[i].RouterOS)
		list[i].WiFi = nil // a CAPsMAN's clients are many: the list carries their number only (SPEC M4.5)
	}
	if err := s.earliestCerts(r.Context(), list); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) getDevice(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	d, err := s.Store.DeviceDetail(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if latest, err := s.Store.LatestByChannel(r.Context()); err == nil {
		d.LatestInChannel = latest[fleet.ChannelOf(&d.Device)]
	}
	d.CVEs, d.CVEMax = s.cveCount(r.Context(), cveCounts{}, d.RouterOS)
	d.PoE = fleet.PoEFor(d.Board, d.Voltage, d.PoEBudgetW, d.PoEPSU, d.Interfaces) // SPEC M4.2
	if d.Certificates, err = s.Store.Certs(r.Context(), []int64{d.ID}, time.Now()); err != nil {
		s.internal(w, err)
		return
	}
	if len(d.Certificates) > 0 {
		d.CertExpires, d.CertDaysLeft = &d.Certificates[0].Expires, &d.Certificates[0].DaysLeft
	} else {
		d.Certificates = []fleet.DeviceCert{}
	}
	types := make([]string, 0, len(d.Interfaces))
	for _, i := range d.Interfaces {
		if i.Type != nil {
			types = append(types, *i.Type)
		}
	}
	d.ConfigAreas = poller.AreasOf(types)
	if d.WiFi != nil && len(d.WiFi.CAPs) > 0 { // SPEC M4.5, M16.9: a CAPsMAN's access points that are devices here
		if err := s.capDevices(r.Context(), u, d.WiFi.CAPs); err != nil {
			s.internal(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, d)
}

// capDevices links each access point of a CAPsMAN to the device in Mayak at
// its address, among the devices the user sees.
func (s *Server) capDevices(ctx context.Context, u *auth.User, caps []fleet.WiFiCAPSnap) error {
	list, err := s.Store.ListDevices(ctx, u, fleet.DeviceQuery{})
	if err != nil {
		return err
	}
	byHost := map[string]int64{}
	for _, d := range list {
		byHost[strings.ToLower(d.Host)] = d.ID
	}
	for i := range caps {
		if id, ok := byHost[strings.ToLower(caps[i].Address)]; ok && caps[i].Address != "" {
			caps[i].DeviceID = &id
		}
	}
	return nil
}

// earliestCerts sets, on each device of the list, the earliest end among its
// certificates (SPEC M16.7).
func (s *Server) earliestCerts(ctx context.Context, list []fleet.Device) error {
	ids := make([]int64, len(list))
	at := map[int64]int{}
	for i := range list {
		ids[i] = list[i].ID
		at[list[i].ID] = i
	}
	certs, err := s.Store.Certs(ctx, ids, time.Now())
	if err != nil {
		return err
	}
	for i := range certs { // the earliest end first
		d := &list[at[certs[i].DeviceID]]
		if d.CertExpires == nil {
			d.CertExpires, d.CertDaysLeft = &certs[i].Expires, &certs[i].DaysLeft
		}
	}
	return nil
}

// vouches: a device u adds or points at another machine may name addresses
// the whole fleet blocks (queue 85, V5): a signed-in admin of all sites. An
// admin of some sites would reach the other sites' routers with it, and an
// API key never decides where writes go (independent audit I8).
func vouches(u *auth.User) bool { return u.ManagesSites() && u.APIKeyID == 0 }

func (s *Server) devicesAllowed(w http.ResponseWriter, u *auth.User) bool {
	if !u.ManagesDevices() {
		writeError(w, http.StatusForbidden, "only admins add, change or delete devices")
		return false
	}
	return true
}

func (s *Server) createDevice(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.devicesAllowed(w, u) {
		return
	}
	var in fleet.DeviceInput
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.validateDevice(r.Context(), u, &in); err != nil {
		s.fail(w, err)
		return
	}
	id, err := s.Store.CreateDevice(r.Context(), in)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.devicesChanged()
	note := s.pauseWithSite(r, id)
	d, err := s.Store.GetDevice(r.Context(), nil, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-create", d.Name, note)
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) updateDevice(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.devicesAllowed(w, u) {
		return
	}
	before, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	var in fleet.DeviceInput
	if !readJSON(w, r, &in) {
		return
	}
	was := ""
	if before.WriteUsername != nil {
		was = *before.WriteUsername
	}
	if (in.WritePassword != nil && *in.WritePassword != "" || in.WriteUsername != nil && strings.TrimSpace(*in.WriteUsername) != was) && !writeAccountAllowed(w, u) {
		return
	}
	if !in.SiteID.Set {
		// keep the current site; scope was checked by GetDevice
		cur, _ := s.Store.GetDevice(r.Context(), nil, id)
		in.SiteID = fleet.Opt[int64]{Set: true, Null: cur.SiteID == nil}
		if cur.SiteID != nil {
			in.SiteID.V = *cur.SiteID
		}
	}
	if err := s.validateDevice(r.Context(), u, &in); err != nil {
		s.fail(w, err)
		return
	}
	if in.PoweredBy.Set && !in.PoweredBy.Null {
		loop, err := s.Store.PoELoop(r.Context(), id, in.PoweredBy.V)
		if err != nil {
			s.fail(w, err)
			return
		}
		if loop {
			writeError(w, http.StatusBadRequest, "poweredBy: a loop — that device is this one, or gets its power from it")
			return
		}
	}
	if err := s.Store.UpdateDevice(r.Context(), id, in); err != nil {
		s.fail(w, err)
		return
	}
	s.forget(id)
	note := ""
	if moved := in.SiteID.Null != (before.SiteID == nil) || (before.SiteID != nil && in.SiteID.V != *before.SiteID); moved {
		note = s.pauseWithSite(r, id) // moved into a paused site: paused with it
	}
	d, err := s.Store.GetDevice(r.Context(), nil, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	siteName := func(id *int64) string {
		if id == nil {
			return "no site"
		}
		if x, err := s.Store.GetSite(r.Context(), *id); err == nil {
			return x.Name
		}
		return fmt.Sprintf("site %d", *id)
	}
	detail := fleet.DeviceChanges(before, d, in, siteName) // queue 24: what was → what became
	if note != "" {
		detail = strings.TrimPrefix(detail+"; "+note, "; ")
	}
	s.Store.LogAt(r.Context(), u, fleet.At(before.SiteID, d.SiteID), "device-update", d.Name, detail) // moved: about both sites
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) duplicateDevice(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.devicesAllowed(w, u) {
		return
	}
	src, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	var body struct {
		Name *string `json:"name"`
		Host *string `json:"host"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	in := fleet.DeviceInput{Name: body.Name, Host: body.Host, SiteID: fleet.Opt[int64]{Set: true, Null: src.SiteID == nil}}
	if src.SiteID != nil {
		in.SiteID.V = *src.SiteID
	}
	if err := s.validateDevice(r.Context(), u, &in); err != nil {
		s.fail(w, err)
		return
	}
	newID, err := s.Store.DuplicateDevice(r.Context(), id, *body.Name, *body.Host, in.Source)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.devicesChanged()
	note := "copy of " + src.Name
	if p := s.pauseWithSite(r, newID); p != "" {
		note += "; " + p
	}
	d, err := s.Store.GetDevice(r.Context(), nil, newID)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-duplicate", d.Name, note)
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.devicesAllowed(w, u) {
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Store.DeleteDevice(r.Context(), id); err != nil {
		s.fail(w, err)
		return
	}
	s.forget(id)
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-delete", d.Name, "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// forget what is kept of the device: it was changed or is gone. What was read
// from its configuration, too: another address may be another router (write-path
// audit A7).
func (s *Server) forget(id int64) {
	of := strconv.FormatInt(id, 10) + "/"
	s.configCache.Range(func(k, _ any) bool {
		if strings.HasPrefix(k.(string), of) {
			s.configCache.Delete(k)
		}
		return true
	})
	if f, ok := s.Prober.(poller.Forgetter); ok {
		f.Forget(id)
	}
	s.devicesChanged()
}

// devicesChanged: a device was added, changed or removed. A new host or name
// recognises other syslog senders, and the login watch learns at once which
// addresses and accounts are Mayak's own.
func (s *Server) devicesChanged() {
	s.Syslog.DevicesChanged()
	if s.IDS != nil {
		s.IDS.DevicesChanged()
	}
}

// testDevice: Test Connection. In live mode a demo device is refused before
// anything is sent (REVIEW SEC-16).
func (s *Server) testDevice(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	t := fleet.TargetOf(d)
	if s.Live && poller.IsDemo(t) {
		writeError(w, http.StatusConflict, "demo device: never contacted in live mode")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	snap := fleet.CheckIdentity(t, s.Prober.Probe(ctx, t))
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-test", d.Name, snap.Status)
	readOnly := snap.ReadOnly != nil && *snap.ReadOnly
	var errMsg any
	if snap.Error != "" {
		errMsg = snap.Error
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": snap.Status == "online", "status": snap.Status, "readOnly": readOnly, "error": errMsg})
}

// writeAccountAllowed: with which account Mayak writes to a router is chosen
// by a signed-in person, never with an API key (ADR-0005 §4, independent
// audit I8).
func writeAccountAllowed(w http.ResponseWriter, u *auth.User) bool {
	if u.APIKeyID != 0 {
		writeError(w, http.StatusForbidden, "the account for changes cannot be changed with an API key: sign in")
		return false
	}
	return true
}

// acceptIdentity: an admin accepts what a refused device presented — a new
// SSH host key, REST certificate, serial number or software ID (REVIEW SEC-5,
// BUG-4). The body is the pending identity exactly as it was shown, so
// something the device presented after the page was loaded is never
// accepted blindly. Nothing is sent to the router.
func (s *Server) acceptIdentity(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !sessionOnly(w, u) || !s.devicesAllowed(w, u) { // it decides which machine gets the passwords next: not with an API key (independent audit I8)
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	var seen fleet.Identity
	if !readJSON(w, r, &seen) {
		return
	}
	if err := s.Store.AcceptIdentity(r.Context(), id, seen, vouches(u)); err != nil {
		s.fail(w, err)
		return
	}
	s.forget(id)
	var what []string
	for _, f := range []struct{ k, v string }{{"SSH host key", seen.SSHHostKey}, {"TLS certificate", seen.TLSFingerprint},
		{"serial", seen.Serial}, {"software ID", seen.SoftwareID}} {
		if f.v != "" {
			what = append(what, f.k+" "+f.v)
		}
	}
	if d.WriteAllowed {
		what = append(what, "Mayak may not write to it until an admin allows it again")
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-accept-identity", d.Name, strings.Join(what, "; "))
	if d, err = s.Store.GetDevice(r.Context(), nil, id); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) tags(w http.ResponseWriter, r *http.Request, u *auth.User) {
	tags, err := s.Store.Tags(r.Context(), u)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tags)
}

// ---- metrics, dashboard, activity ----------------------------------------------------

func (s *Server) metrics(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	q, ok := query(w, r, "metric", "range")
	if !ok {
		return
	}
	if _, err := s.Store.GetDevice(r.Context(), u, id); err != nil {
		s.fail(w, err)
		return
	}
	metric, rng := q["metric"], q["range"]
	if metric == "" {
		metric = "cpu"
	}
	if rng == "" {
		rng = "24h"
	}
	if !tokRe.MatchString(metric) && fleet.SensorName(metric) == "" { // or "sensor:<name>" (SPEC M3.5)
		writeError(w, http.StatusBadRequest, "invalid metric")
		return
	}
	if _, ok := fleet.Ranges[rng]; !ok {
		writeError(w, http.StatusBadRequest, "range must be 1h, 6h, 24h, 7d or 30d")
		return
	}
	points, err := s.Store.Points(r.Context(), id, metric, rng)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"metric": metric, "range": rng, "stepMs": fleet.Step(rng).Milliseconds(), "points": points})
}

func (s *Server) availableMetrics(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.Store.GetDevice(r.Context(), u, id); err != nil {
		s.fail(w, err)
		return
	}
	list, err := s.Store.AvailableMetrics(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// traffic: an interface's traffic history in bits per second (SPEC M3.5).
func (s *Server) traffic(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	q, ok := query(w, r, "iface", "range")
	if !ok {
		return
	}
	if _, err := s.Store.GetDevice(r.Context(), u, id); err != nil {
		s.fail(w, err)
		return
	}
	iface, rng := q["iface"], q["range"]
	if rng == "" {
		rng = "24h"
	}
	if !fleet.ValidIfaceName(iface) {
		writeError(w, http.StatusBadRequest, "iface must be an interface name")
		return
	}
	if _, ok := fleet.TrafficRanges[rng]; !ok {
		writeError(w, http.StatusBadRequest, "range must be 1h, 6h, 24h, 7d or 30d")
		return
	}
	points, err := s.Store.TrafficPoints(r.Context(), id, iface, rng)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"iface": iface, "range": rng, "stepMs": fleet.TrafficStep(rng).Milliseconds(), "points": points})
}

// trafficPorts (queue 36, SPEC M4.1): the last hour of every physical port
// of a device, minute by minute, for the sparklines of the faceplate - one
// request instead of one a port. Each port is read on the (device, iface,
// ts) key; at most 128 ports.
func (s *Server) trafficPorts(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, ok := query(w, r); !ok {
		return
	}
	d, err := s.Store.DeviceDetail(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	ports := map[string][]fleet.TrafficPoint{}
	for _, i := range d.Interfaces {
		if len(ports) == 128 {
			break
		}
		if i.Type == nil || !physicalPort(*i.Type) || !fleet.ValidIfaceName(i.Name) {
			continue
		}
		points, err := s.Store.TrafficPoints(r.Context(), id, i.Name, "1h")
		if err != nil {
			s.fail(w, err)
			return
		}
		ports[i.Name] = points
	}
	writeJSON(w, http.StatusOK, map[string]any{"range": "1h", "stepMs": fleet.TrafficStep("1h").Milliseconds(), "ports": ports})
}

// physicalPort: the interface types the faceplate shows (device-detail.js GROUPS).
func physicalPort(typ string) bool {
	switch typ {
	case "ether", "sfp", "sfp-sfpplus", "combo":
		return true
	}
	return false
}

// trafficMonth (SPEC M4.8): the bytes an interface moved since the start of
// this calendar month (the server's local time), for a data plan's limit.
func (s *Server) trafficMonth(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	q, ok := query(w, r, "iface")
	if !ok {
		return
	}
	if _, err := s.Store.GetDevice(r.Context(), u, id); err != nil {
		s.fail(w, err)
		return
	}
	if !fleet.ValidIfaceName(q["iface"]) {
		writeError(w, http.StatusBadRequest, "iface must be an interface name")
		return
	}
	from := fleet.MonthStart(time.Now())
	rx, tx, err := s.Store.TrafficSince(r.Context(), id, q["iface"], from)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"iface": q["iface"], "month": from.Format("2006-01"),
		"from": from.UTC().Format(time.DateTime), "rxBytes": rx, "txBytes": tx})
}

// lteUsage (SPEC M4.8): a device's LTE data this month and its plan.
func (s *Server) lteUsage(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, ok := query(w, r); !ok {
		return
	}
	v, err := s.Store.LTEMonthUsage(r.Context(), u, id, time.Now())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// putPoEBudget (SPEC M4.2): set or clear a device's own PoE budget (its
// power supply, W); only what Mayak compares against, nothing is sent.
func (s *Server) putPoEBudget(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.devicesAllowed(w, u) {
		return
	}
	var in struct {
		Watts *float64 `json:"watts"` // null: the model's
		PSU   *string  `json:"psu"`   // a MikroTik supply by name, instead of watts
	}
	if !readJSON(w, r, &in) {
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Store.SetPoEBudget(r.Context(), u, id, in.Watts, in.PSU); err != nil {
		s.fail(w, err)
		return
	}
	detail := "the model's"
	if in.Watts != nil {
		detail = fmt.Sprintf("%g W", *in.Watts)
	} else if in.PSU != nil {
		detail = "power supply " + *in.PSU
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-poe-budget", d.Name, detail)
	writeJSON(w, http.StatusOK, map[string]any{"watts": in.Watts, "psu": in.PSU})
}

// putLTELimit (SPEC M4.8): set or clear a device's monthly LTE limit; only
// what Mayak warns about, nothing is sent to the router.
func (s *Server) putLTELimit(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.devicesAllowed(w, u) {
		return
	}
	var in struct {
		LimitMB *int `json:"limitMb"` // null: none
		WarnPct int  `json:"warnPct"` // 0: 80
	}
	if !readJSON(w, r, &in) {
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Store.SetLTELimit(r.Context(), u, id, in.LimitMB, in.WarnPct); err != nil {
		s.fail(w, err)
		return
	}
	detail := "none"
	if in.LimitMB != nil {
		warn := in.WarnPct
		if warn == 0 {
			warn = 80
		}
		detail = fmt.Sprintf("%d MB a month, warn at %d%%", *in.LimitMB, warn)
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-lte-limit", d.Name, detail)
	v, err := s.Store.LTEMonthUsage(r.Context(), u, id, time.Now())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// historyGaps: the holes in the poll history of the devices the user sees
// (SPEC M3.5); range 24h|7d|30d, min = shortest gap in minutes (5–1440).
func (s *Server) historyGaps(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "range", "min")
	if !ok {
		return
	}
	rng := q["range"]
	if rng == "" {
		rng = "7d"
	}
	if _, ok := fleet.GapRanges[rng]; !ok {
		writeError(w, http.StatusBadRequest, "range must be 24h, 7d or 30d")
		return
	}
	minutes := 15
	if v := q["min"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 5 || n > 1440 {
			writeError(w, http.StatusBadRequest, "min must be 5 to 1440 minutes")
			return
		}
		minutes = n
	}
	rep, err := s.Store.HistoryGaps(r.Context(), u, rng, minutes)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) trafficInterfaces(w http.ResponseWriter, r *http.Request, u *auth.User) {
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
	list, err := s.Store.TrafficInterfaces(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	d, err := s.Store.Dashboard(r.Context(), u)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Summary["attentionAcked"] = 0
	d.Summary["cveHigh"] = 0 // routers with a High or Critical CVE (SPEC M9.1) not acknowledged (M17.3)
	acks, err := s.Store.AckSetOf(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	counts := cveCounts{}
	for _, g := range d.Grouped {
		for i := range g.Devices {
			x := &g.Devices[i]
			if fleet.NeedsAttention(x.Status) && acks.Has("status", x.ID, x.Status) {
				d.Summary["attention"]-- // acknowledged: not raised (SPEC M17.3)
				d.Summary["attentionAcked"]++
			}
			x.CVEs, x.CVEMax = s.cveCount(r.Context(), counts, x.RouterOS)
			if (x.CVEMax == "HIGH" || x.CVEMax == "CRITICAL") && s.highNotAcked(r.Context(), acks, x.ID, *x.RouterOS) {
				d.Summary["cveHigh"]++
				x.CVERaised = true
			}
		}
	}
	// queue 45: an uplink below its usual speed needs attention too; its router
	// is online (offline ones are not listed), so it is counted once
	slow, err := s.Store.SlowUplinks(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	d.SlowUplinks = []fleet.PortSpeed{}
	raised, known := map[int64]bool{}, map[int64]bool{}
	for _, p := range slow {
		if acks.Has("uplink-speed", p.DeviceID, p.AckRef) {
			known[p.DeviceID] = true
			continue
		}
		raised[p.DeviceID] = true
		d.SlowUplinks = append(d.SlowUplinks, p)
	}
	// queue 61: a router that stopped sending its log; online too, so one
	// device is counted once whatever it is raised for
	silent, err := s.Store.SilentLogs(r.Context(), u, s.LogSilence)
	if err != nil {
		s.internal(w, err)
		return
	}
	d.SilentLogs = []fleet.LogSource{}
	for _, x := range silent {
		if acks.Has("log-silent", x.DeviceID, x.AckRef) {
			known[x.DeviceID] = true
			continue
		}
		raised[x.DeviceID] = true
		d.SilentLogs = append(d.SilentLogs, x)
	}
	d.Summary["attention"] += len(raised)
	for id := range known {
		if !raised[id] {
			d.Summary["attentionAcked"]++
		}
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) activity(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !u.AtLeast("admin") {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	q, ok := query(w, r, "limit", "user", "action", "site", "from", "to", "q")
	if !ok {
		return
	}
	// queue 24: filters
	f := fleet.ActivityFilter{User: q["user"], Action: q["action"], Q: q["q"]}
	if v := q["site"]; v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id < 0 {
			writeError(w, http.StatusBadRequest, "site must be a site id, or 0 for devices without a site")
			return
		}
		f.Site = &id
	}
	for _, p := range []struct {
		name string
		to   *string
	}{{"from", &f.From}, {"to", &f.To}} {
		v := q[p.name]
		if v == "" {
			continue
		}
		ok := false
		for _, layout := range []string{"2006-01-02", "2006-01-02 15:04", "2006-01-02 15:04:05"} {
			if _, err := time.Parse(layout, v); err == nil && len(v) == len(layout) {
				ok = true
			}
		}
		if !ok {
			writeError(w, http.StatusBadRequest, p.name+" must be a UTC time: YYYY-MM-DD, YYYY-MM-DD HH:MM or YYYY-MM-DD HH:MM:SS")
			return
		}
		*p.to = v
	}
	for _, v := range []string{f.User, f.Action, f.Q} {
		if len(v) > 200 {
			writeError(w, http.StatusBadRequest, "a filter is at most 200 characters")
			return
		}
	}
	limit := 200
	if v := q["limit"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "limit must be a positive number")
			return
		}
		limit = min(n, 1000)
	}
	f.Limit = limit
	list, err := s.Store.FilterActivity(r.Context(), u, f)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}
