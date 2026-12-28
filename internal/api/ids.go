package api

// Login attacks seen in the routers' syslog (SPEC M9.4): the offenders the
// user may see (those that hit routers of their sites, with only those
// routers), the settings, and the whitelist — managed by admins of the
// whole fleet, as it applies to every router.

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/ids"
	"mayak/internal/poller"
)

type offenderRow struct {
	fleet.Offender
	// Net: the offender is an IPv6 /64, kept under its network address
	// ("2001:db8:a:b::/64"; attack review A14)
	Net     string      `json:"net,omitempty"`
	Active  bool        `json:"active"`
	Country string      `json:"country"` // two letters from the local GeoIP table (queue 31); "" = unknown
	Routers []cveDevice `json:"routers"` // the routers it hit that the user sees
	Blocks  []blockRow  `json:"blocks"`  // how blocking went on the routers the user sees
}

type blockRow struct {
	fleet.BlockRow
	Name string `json:"name"`
}

// blockingRouter: a router that puts offenders on its list, as the page shows it.
type blockingRouter struct {
	cveDevice
	Why string `json:"why,omitempty"` // why it cannot take the writes now
}

func (s *Server) idsOverview(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok {
		return
	}
	devices, err := s.Store.ListDevices(r.Context(), u, fleet.DeviceQuery{})
	if err != nil {
		s.internal(w, err)
		return
	}
	sites, err := s.Store.ListSites(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	siteName := map[int64]string{}
	for _, x := range sites {
		siteName[x.ID] = x.Name
	}
	seen := map[int64]cveDevice{}
	blocking := []blockingRouter{}
	heard, err := s.Store.HeardAll(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	var m *ids.Measured // queue 87: how far the measurement before auto mode is
	if s.IDS != nil && s.Syslog != nil {
		if m, err = s.IDS.Measured(r.Context()); err != nil {
			s.internal(w, err)
			return
		}
	}
	ready := []readyRouter{}
	for i, d := range devices {
		c := cveDevice{ID: d.ID, Name: d.Name, Installed: str(d.RouterOS)}
		if d.SiteID != nil {
			c.Site = siteName[*d.SiteID]
		}
		seen[d.ID] = c
		if d.IDSBlock {
			blocking = append(blocking, blockingRouter{cveDevice: c, Why: s.cannotBlock(&devices[i])})
		}
		if d.Enabled && !(s.Live && poller.IsDemo(fleet.TargetOf(&devices[i]))) {
			ready = append(ready, readyOf(&devices[i], c, heard[d.ID], m, time.Now()))
		}
	}
	results, err := s.Store.BlockRows(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	now := time.Now()
	list, err := s.Store.Offenders(r.Context(), now.Add(-7*24*time.Hour).UnixMilli())
	if err != nil {
		s.internal(w, err)
		return
	}
	rows := []offenderRow{}
	for _, o := range list {
		row := offenderRow{Offender: o, Active: o.Until > now.UnixMilli(), Routers: []cveDevice{}, Blocks: []blockRow{}}
		if ip, err := netip.ParseAddr(o.IP); err == nil {
			if ids.IsNet(ip) {
				row.Net = ids.Label(ip)
			}
			row.Country = s.GeoIP.Country(ip)
		}
		for _, b := range results[o.IP] {
			if d, ok := seen[b.DeviceID]; ok {
				row.Blocks = append(row.Blocks, blockRow{BlockRow: b, Name: d.Name})
			}
		}
		mine := []int64{}
		for _, id := range o.Devices {
			if d, ok := seen[id]; ok {
				row.Routers = append(row.Routers, d)
				mine = append(mine, id)
			}
		}
		if len(mine) == 0 {
			continue // another site's business
		}
		row.Devices = mine
		rows = append(rows, row)
	}
	out := map[string]any{"mode": s.Settings.Str("ids.mode"), "threshold": s.Settings.Int("ids.threshold"),
		"windowMinutes": s.Settings.Int("ids.window"), "timeoutHours": s.Settings.Int("ids.timeout"),
		"denied": s.Settings.Str("ids.denied") == "on", "syslog": s.Syslog != nil, "offenders": rows, "canManage": u.ManagesSites(),
		"maxPerHour": s.Settings.Int("ids.max_per_hour"), "list": ids.List, "blocking": blocking, "canChooseRouters": u.ManagesDevices(),
		"ready": ready, "readOnly": s.Cfg.ReadOnly, "canAskLogs": u.AtLeast("operator"),
		"maxPerHourAuto": false, "resumeAt": nil, "resumeHours": s.Settings.Int("ids.resume_hours")}
	if s.IDS != nil {
		// the safety stop as it is applied: a number set by hand, or worked
		// out from the number of routers (attack review A14)
		out["maxPerHour"], out["maxPerHourAuto"] = s.IDS.Limit()
		if at := s.IDS.ResumeAt(); !at.IsZero() {
			out["resumeAt"] = at.UnixMilli()
		}
	}
	// how many new offenders an hour there are: what the safety stop is
	// measured against before auto is switched on (fleet-wide numbers, no
	// address or router in them)
	hours, err := s.Store.OffenderHours(r.Context(), now.Add(-7*24*time.Hour).UnixMilli())
	if err != nil {
		s.internal(w, err)
		return
	}
	out["rate"] = offenderRate(hours, now)
	out["measure"] = nil
	if m != nil {
		out["measure"] = m
	}
	vpn, err := s.vpnFailures(r.Context(), u, seen, now)
	if err != nil {
		s.internal(w, err)
		return
	}
	out["vpn"] = vpn
	out["flood"] = nil
	if s.IDS != nil {
		if untold, dropped, until := s.IDS.Flood(); untold > 0 { // audit D17
			out["flood"] = map[string]any{"more": untold, "notListed": dropped, "until": until.UnixMilli()}
		}
	}
	out["geoip"] = nil
	if s.GeoIP != nil {
		out["geoip"] = s.GeoIP.Status()
		out["countries"] = s.GeoIP.Codes() // the list generator (queue 34)
	}
	// failed sign-ins to Mayak itself (queue 35): for those who see them in
	// the activity log (admins of every site)
	if u.AtLeast("admin") && u.Unrestricted() {
		f, err := s.Store.SignInFailures(r.Context())
		if err != nil {
			s.internal(w, err)
			return
		}
		for i := range f.Top {
			if a, err := netip.ParseAddr(f.Top[i].IP); err == nil {
				f.Top[i].Country = s.GeoIP.Country(a)
			}
		}
		out["signIns"] = f
		out["signInAlert"] = s.Settings.Int("auth.alert_failures")
	}
	if u.ManagesSites() {
		wl, err := s.Store.Whitelist(r.Context())
		if err != nil {
			s.internal(w, err)
			return
		}
		out["whitelist"] = wl
		if s.IDS != nil {
			out["learned"] = s.IDS.Learned()
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// vpnRow: the VPN logins a router refused, as its log says (queue 164).
type vpnRow struct {
	cveDevice
	Day    int       `json:"day"`   // the last 24 h
	Week   int       `json:"week"`  // the last 7 days
	Names  int       `json:"names"` // different accounts tried in them, as far as they are kept apart
	Tried  []string  `json:"tried"` // the most tried ones; operators and up
	From   []vpnFrom `json:"from"`
	LastAt int64     `json:"lastAt"`
}

type vpnFrom struct {
	IP      string `json:"ip"`
	Country string `json:"country"`
	N       int    `json:"n"`
}

// vpnFailures: by router, of the ones the user sees, the most first.
func (s *Server) vpnFailures(ctx context.Context, u *auth.User, seen map[int64]cveDevice, now time.Time) ([]vpnRow, error) {
	list, err := s.Store.VPNFailures(ctx, now.Add(-7*24*time.Hour))
	if err != nil {
		return nil, err
	}
	type sums struct{ names, from map[string]int }
	rows, by := map[int64]*vpnRow{}, map[int64]sums{}
	day := now.Add(-24*time.Hour).UnixMilli() / 3600000
	for _, f := range list {
		d, ok := seen[f.DeviceID]
		if !ok {
			continue
		}
		r := rows[f.DeviceID]
		if r == nil {
			r = &vpnRow{cveDevice: d, Tried: []string{}, From: []vpnFrom{}}
			rows[f.DeviceID], by[f.DeviceID] = r, sums{map[string]int{}, map[string]int{}}
		}
		r.Week += f.N
		if f.Hour > day {
			r.Day += f.N
		}
		r.LastAt = max(r.LastAt, f.LastAt)
		if f.Name != "" {
			by[f.DeviceID].names[f.Name] += f.N
		}
		if f.Addr != "" {
			by[f.DeviceID].from[f.Addr] += f.N
		}
	}
	most := func(m map[string]int) []string { // the five largest
		keys := slices.SortedFunc(maps.Keys(m), func(a, b string) int { return cmp.Or(m[b]-m[a], strings.Compare(a, b)) })
		return keys[:min(5, len(keys))]
	}
	out := []vpnRow{}
	for id, r := range rows {
		r.Names = len(by[id].names)
		if u.AtLeast("operator") {
			r.Tried = append(r.Tried, most(by[id].names)...)
		}
		for _, ip := range most(by[id].from) {
			f := vpnFrom{IP: ip, N: by[id].from[ip]}
			if a, err := netip.ParseAddr(ip); err == nil {
				f.Country = s.GeoIP.Country(a)
			}
			r.From = append(r.From, f)
		}
		out = append(out, *r)
	}
	slices.SortFunc(out, func(a, b vpnRow) int { return cmp.Or(b.Week-a.Week, strings.Compare(a.Name, b.Name)) })
	return out, nil
}

// readyRouter: what a router lacks for a block to follow from its messages
// (queue 81; ids.Lacks), and what that was judged by.
type readyRouter struct {
	cveDevice
	Lacks     []string `json:"lacks"`
	HeardAt   *int64   `json:"heardAt"`   // its last syslog message, the trusted way or not
	TrustedAt *int64   `json:"trustedAt"` // the last one over TCP from its address, in CEF
	LoginAt   *int64   `json:"loginAt"`   // the last login message that proves itself
	LogAt     *int64   `json:"logAt"`     // its own log was asked last
	LogError  string   `json:"logError,omitempty"`
	OwnAt     *int64   `json:"ownAt"` // the last login of Mayak itself found in it
	OwnIP     string   `json:"ownIp,omitempty"`
	// Measured: the hours of the measurement this router was a part of; 0: an
	// attack on it would not have been counted (queue 160)
	Measured int `json:"measured"`
}

func readyOf(d *fleet.Device, c cveDevice, h fleet.Heard, m *ids.Measured, now time.Time) readyRouter {
	at := func(ms int64) *int64 {
		if ms == 0 {
			return nil
		}
		return &ms
	}
	lacks := ids.Lacks(d, h, now)
	return readyRouter{cveDevice: c, Lacks: lacks, Measured: ids.MeasuredHours(m, lacks, h), HeardAt: at(max(h.TrustedAt, h.OtherAt)), TrustedAt: at(h.TrustedAt),
		LoginAt: at(h.LoginAt), LogAt: at(h.LogAt), LogError: h.LogError, OwnAt: at(h.OwnAt), OwnIP: h.OwnIP}
}

// loginLog reads a router's own log for the logins in it, as the watch does
// before a block, so a person sees beforehand that it can (queue 81). Only
// reads; operators and up, like every request to a router.
func (s *Server) loginLog(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, ok := query(w, r); !ok {
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "operators and up read a router's log (each read is a request to the router)")
		return
	}
	if s.IDS == nil {
		writeError(w, http.StatusNotImplemented, "the login watch is not running")
		return
	}
	if why := s.notRead(d); why != "" {
		writeError(w, http.StatusConflict, why)
		return
	}
	list, err := s.IDS.AskLog(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusBadGateway, "the router's log was not read: "+err.Error())
		return
	}
	failed := 0
	for _, l := range list {
		if !l.Success {
			failed++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"logins": len(list) - failed, "failures": failed})
}

// offenderRate sums the hours up: the last 24 hours, the last 7 days and the
// busiest clock hour of them. Confirmed: addresses whose failures the
// routers' own logs hold - each is a block in auto mode; reported: by trusted
// messages, borne out or not; listed: every new offender. Of the hours before
// the routers were asked (0.7.53) the reported ones count as confirmed -
// rather too many than too few; unchecked7d says how many those are.
func offenderRate(hours []fleet.OffenderHour, now time.Time) map[string]any {
	day := now.Add(-24 * time.Hour).UnixMilli()
	var c24, c7, r24, r7, l24, l7, peak, unchecked int
	var peakAt any
	for _, h := range hours {
		confirmed := h.InLogs
		if !h.Asked {
			confirmed = h.Reported
			unchecked += h.Reported
		}
		c7 += confirmed
		r7 += h.Reported
		l7 += h.Listed
		if h.At+3600000 > day {
			c24 += confirmed
			r24 += h.Reported
			l24 += h.Listed
		}
		if confirmed > peak {
			peak, peakAt = confirmed, h.At
		}
	}
	var since any
	if len(hours) > 0 {
		since = hours[0].At
	}
	return map[string]any{"confirmed24h": c24, "confirmed7d": c7, "listed24h": l24, "listed7d": l7,
		"reported24h": r24, "reported7d": r7, "unchecked7d": unchecked,
		"confirmedPeakHour": peak, "confirmedPeakAt": peakAt, "since": since}
}

func (s *Server) whitelistAllowed(w http.ResponseWriter, u *auth.User) bool {
	if !sessionOnly(w, u) { // it takes blocks off the routers and decides who may be blocked: API keys never write (ADR-0005 §4, independent audit I8)
		return false
	}
	if !u.ManagesSites() {
		writeError(w, http.StatusForbidden, "the whitelist applies to every router: only an admin of all sites changes it")
		return false
	}
	return true
}

func (s *Server) addWhitelist(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.whitelistAllowed(w, u) {
		return
	}
	var in struct {
		CIDR string `json:"cidr"`
		Note string `json:"note"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	p, err := ids.ParseCIDR(in.CIDR)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	note := strings.TrimSpace(in.Note)
	if len(note) > 200 {
		writeError(w, http.StatusBadRequest, "note: at most 200 characters")
		return
	}
	e, err := s.Store.AddWhitelist(r.Context(), p.String(), note)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "ids-whitelist-add", e.CIDR, note)
	if s.IDS != nil {
		s.IDS.Reload(r.Context()) // offenders it now covers are forgotten
	}
	writeJSON(w, http.StatusCreated, e)
}

func (s *Server) deleteWhitelist(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.whitelistAllowed(w, u) {
		return
	}
	e, err := s.Store.DeleteWhitelist(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Store.Log(r.Context(), u, "ids-whitelist-delete", e.CIDR, "")
	if s.IDS != nil {
		s.IDS.Reload(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// cannotBlock: why a router cannot put offenders on its list now ("" = it
// can): it must take commands (ADR-0005) with an account that may write.
func (s *Server) cannotBlock(d *fleet.Device) string {
	if s.Cfg.ReadOnly {
		return readOnlyText
	}
	if why := poller.Refusal(d, s.Live); why != "" {
		return why
	}
	if d.ReadOnly && !d.HasWriteAccount {
		return "its account is read-only: give it an account for changes"
	}
	return ""
}

// idsRouters: which routers put offenders on their address-list (SPEC M9.4
// auto mode). Admins, for routers they see; switching one on needs it to
// take writes and a confirmation, as every change to routers does.
func (s *Server) idsRouters(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) { // API keys never write to routers (ADR-0005 §4, REVIEW R3)
		return
	}
	if !u.ManagesDevices() {
		writeError(w, http.StatusForbidden, "only admins choose the routers that block")
		return
	}
	var in struct {
		DeviceIDs []int64 `json:"deviceIds"`
		Block     *bool   `json:"block"`
		Confirm   bool    `json:"confirm"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.DeviceIDs) == 0 || in.Block == nil {
		writeError(w, http.StatusBadRequest, "deviceIds and block are required")
		return
	}
	if *in.Block && s.Cfg.ReadOnly {
		s.noWrites(w)
		return
	}
	if *in.Block && !in.Confirm {
		writeError(w, http.StatusBadRequest, "switching blocking on writes to the routers by itself: send \"confirm\": true with the exact device ids")
		return
	}
	visible, err := s.Store.ListDevices(r.Context(), u, fleet.DeviceQuery{})
	if err != nil {
		s.internal(w, err)
		return
	}
	byID := map[int64]*fleet.Device{}
	for i := range visible {
		byID[visible[i].ID] = &visible[i]
	}
	names, sites := []string{}, []*int64{}
	for _, id := range in.DeviceIDs {
		d := byID[id]
		if d == nil {
			writeError(w, http.StatusNotFound, fmt.Sprintf("device %d not found", id))
			return
		}
		if *in.Block {
			if why := s.cannotBlock(d); why != "" {
				writeError(w, http.StatusConflict, d.Name+": "+why)
				return
			}
		}
		names = append(names, d.Name)
		sites = append(sites, d.SiteID)
	}
	if err := s.Store.SetIDSBlock(r.Context(), in.DeviceIDs, *in.Block); err != nil {
		s.internal(w, err)
		return
	}
	action := map[bool]string{true: "ids-block-on", false: "ids-block-off"}[*in.Block]
	s.Store.LogAt(r.Context(), u, fleet.At(sites...), action, strings.Join(names, ", "), fmt.Sprintf("%d routers", len(names)))
	if !*in.Block && s.IDS != nil {
		s.IDS.ReleaseDevices(in.DeviceIDs) // what they blocked comes off them (REVIEW R4)
	} else if s.IDS != nil {
		s.IDS.Joined(in.DeviceIDs) // the addresses blocked now go to them, too (queue 85, V9)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// idsSources: whose messages may lead to a block on the whole fleet (queue
// 85, V5). The devices an admin of all sites adds count at once; the ones
// somebody else added, or pointed at another machine, when such an admin says
// so here. It writes to no router.
func (s *Server) idsSources(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) {
		return
	}
	if !u.ManagesSites() {
		writeError(w, http.StatusForbidden, "what a router reports may block an address on every site: only an admin of all sites allows it")
		return
	}
	var in struct {
		DeviceIDs []int64 `json:"deviceIds"`
		Source    *bool   `json:"source"`
		Confirm   bool    `json:"confirm"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.DeviceIDs) == 0 || in.Source == nil {
		writeError(w, http.StatusBadRequest, "deviceIds and source are required")
		return
	}
	if *in.Source && !in.Confirm {
		writeError(w, http.StatusBadRequest, "what these routers report may then block an address on every site: send \"confirm\": true with the exact device ids")
		return
	}
	names, sites := []string{}, []*int64{}
	for _, id := range in.DeviceIDs {
		d, err := s.Store.GetDevice(r.Context(), u, id)
		if err != nil {
			s.fail(w, err)
			return
		}
		names, sites = append(names, d.Name), append(sites, d.SiteID)
	}
	if err := s.Store.SetIDSSource(r.Context(), in.DeviceIDs, *in.Source); err != nil {
		s.internal(w, err)
		return
	}
	action := map[bool]string{true: "ids-source-on", false: "ids-source-off"}[*in.Source]
	s.Store.LogAt(r.Context(), u, fleet.At(sites...), action, strings.Join(names, ", "), fmt.Sprintf("%d routers", len(names)))
	if s.IDS != nil {
		s.IDS.Reload(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// idsRelease: take an address off the list here and off every router that
// blocks (admins of all sites: the routers are the whole fleet's).
func (s *Server) idsRelease(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !sessionOnly(w, u) { // a release writes to the routers (ADR-0005 §4, REVIEW R3)
		return
	}
	if !u.ManagesSites() {
		writeError(w, http.StatusForbidden, "releasing touches every router that blocks: only an admin of all sites does it")
		return
	}
	var in struct {
		IP      string `json:"ip"`
		Confirm bool   `json:"confirm"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(in.IP))
	if err != nil {
		writeError(w, http.StatusBadRequest, "ip: an IPv4 or IPv6 address")
		return
	}
	if !in.Confirm {
		writeError(w, http.StatusBadRequest, "releasing writes to the routers: send \"confirm\": true")
		return
	}
	if s.IDS == nil {
		writeError(w, http.StatusNotImplemented, "no login-attack watch")
		return
	}
	// who asked, before anything is sent: the answer may find nobody (a closed
	// tab, independent audit I10); what came of it is logged as ids-release
	// No entry, no write, as for every other write (I6).
	if err := s.Store.LogFirst(r.Context(), u, nil, "ids-release-request", ip.Unmap().String(), ""); err != nil {
		writeError(w, http.StatusInternalServerError, "nothing was sent: the activity log could not be written")
		return
	}
	res, err := s.IDS.Release(r.Context(), ip.Unmap())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	out := []map[string]any{}
	for _, x := range res {
		out = append(out, map[string]any{"deviceId": x.Device, "name": x.Name, "error": x.Error})
	}
	writeJSON(w, http.StatusOK, map[string]any{"routers": out})
}
