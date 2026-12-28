package api

// Security page (SPEC M9): the issues of the routers the user sees, the most
// urgent first — flagged by RouterOS (device-mode, M9.3), known
// vulnerabilities (CVEs from NVD matched by version, M9.1), then the patch
// gap (security fixes MikroTik released in the router's branch after its
// version, M9.2). Read from what the poller and the feeds stored: nothing
// goes to a router, NVD or MikroTik here, except on "refresh".

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"mayak/internal/auth"
	"mayak/internal/backup"
	"mayak/internal/cves"
	"mayak/internal/fleet"
	"mayak/internal/routeros"
	"mayak/internal/updates"
)

type gapRow struct {
	ID        int64         `json:"id"`
	Name      string        `json:"name"`
	Site      string        `json:"site"`
	Installed string        `json:"installed"`
	Branch    string        `json:"branch"`
	Fixes     []updates.Fix `json:"fixes"` // oldest first
}

// certRow: a certificate of a router that ends soon or has ended.
type certRow struct {
	ID     int64  `json:"id"`
	Device string `json:"device"`
	Site   string `json:"site"`
	fleet.DeviceCert
}

// openServiceRow: an enabled IP service without "available from" on a router.
type openServiceRow struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Site    string `json:"site"`
	Service string `json:"service"`
	Port    int    `json:"port"`
	// judged by the last backup (queue 174); empty: no backup, or the router
	// has changed since
	Verdict   string `json:"verdict,omitempty"`
	Why       string `json:"why,omitempty"`
	NoLink    bool   `json:"noLink,omitempty"`
	CheckedAt int64  `json:"checkedAt,omitempty"`
}

// openDNSRow: a router whose DNS strangers may reach, by its last backup.
type openDNSRow struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Site string `json:"site"`
	backup.Resolver
}

// oldVPNRow: a router people dial in to over PPTP or unencrypted L2TP, judged
// from its last backup (queue 161).
type oldVPNRow struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Site string `json:"site"`
	backup.OldVPN
	Recent *int `json:"recent"` // of Users, who came in over it within 30 days as far as is known (queue 183); nil: the poll has not read them
	Moved  *int `json:"moved"`  // of Users, whom an admin has marked as moved to a new VPN (queue 185)
	Left   *int `json:"left"`   // who came in within 30 days and is not moved, or came back
	// queue 186: when the poll read them; nothing is counted from a reading
	// older than vpnStale, and Off, "it can be switched off", is said only when
	// nobody is left and no RADIUS server lets in others
	ReadAt *int64 `json:"readAt"`
	Off    bool   `json:"off"`
}

// count: who of the router's list still needs this VPN.
func (row *oldVPNRow) count(list []fleet.VPNUser, now time.Time) {
	if len(list) == 0 {
		return
	}
	row.ReadAt = &list[0].ReadAt
	if now.Sub(time.UnixMilli(*row.ReadAt)) >= vpnStale {
		return
	}
	service, since := strings.TrimPrefix(row.Service, "vpn-"), now.Add(-vpnRecent)
	recent, moved, left := 0, 0, 0
	for _, x := range list {
		if x.UsedSince(service, since) {
			recent++
		}
		if x.Allows(service) && x.MovedAt != nil {
			moved++
		}
		if x.Left(service, since) {
			left++
		}
	}
	row.Recent, row.Moved, row.Left = &recent, &moved, &left
	row.Off = left == 0 && !row.Radius
}

// over6Row: a router whose services strangers reach over IPv6 (queue 167).
type over6Row struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Site     string   `json:"site"`
	Services []string `json:"services"` // "ssh (22)"
	backup.Over6
}

// missedRow: a router with interfaces that look like uplinks (queue 171).
type missedRow struct {
	ID         int64                 `json:"id"`
	Name       string                `json:"name"`
	Site       string                `json:"site"`
	Interfaces []backup.MissedUplink `json:"interfaces"`
}

type flaggedRow struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Site string `json:"site"`
}

type cveDevice struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Site      string `json:"site"`
	Installed string `json:"installed"`
}

type cveRow struct {
	cves.CVE
	RangeText  []string       `json:"rangeText"`  // "7.0 ≤ v < 7.23.6"
	Devices    []cveDevice    `json:"devices"`    // the routers the user sees that have it
	Neighbours []cveNeighbour `json:"neighbours"` // routers that are no device here and have it (SPEC M16.9)
}

// cveNeighbour: a MikroTik neighbour that is no device here, by what its
// neighbour table entry says.
type cveNeighbour struct {
	Key      string `json:"key"`
	Identity string `json:"identity"`
	Address  string `json:"address"`
}

// unmanagedRow: a router that is no device here but a neighbour of the
// routers the user sees, with the CVEs its reported version has (SPEC M16.9).
type unmanagedRow struct {
	fleet.Candidate
	Installed string   `json:"installed"`
	CVEs      []cveHit `json:"cves"` // most severe first
}

type cveHit struct {
	ID       string  `json:"id"`
	Severity string  `json:"severity"`
	Score    float64 `json:"score"`
}

func (s *Server) securityIssues(w http.ResponseWriter, r *http.Request, u *auth.User) {
	q, ok := query(w, r, "device")
	if !ok {
		return
	}
	devices, err := s.Store.ListDevices(r.Context(), u, fleet.DeviceQuery{})
	if err != nil {
		s.internal(w, err)
		return
	}
	if q["device"] != "" { // one router's page (its CVE card)
		id, err := strconv.ParseInt(q["device"], 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "device must be a device id")
			return
		}
		var one []fleet.Device
		for _, d := range devices {
			if d.ID == id {
				one = append(one, d)
			}
		}
		if one == nil {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		devices = one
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
	acks, err := s.Store.AckSetOf(r.Context(), u) // acknowledged items leave the lists (SPEC M17.3)
	if err != nil {
		s.internal(w, err)
		return
	}
	var known []cves.CVE
	if s.CVEs != nil {
		if known, err = s.CVEs.List(r.Context()); err != nil {
			s.internal(w, err)
			return
		}
	}
	rows := make([]cveRow, len(known))
	for i, c := range known {
		rows[i] = cveRow{CVE: c, RangeText: []string{}, Devices: []cveDevice{}, Neighbours: []cveNeighbour{}}
		for _, rg := range c.Ranges {
			rows[i].RangeText = append(rows[i].RangeText, rg.String())
		}
	}
	flagged, gaps := []flaggedRow{}, []gapRow{}
	// services open to any address (SPEC M16.8): as the routers said last; whether
	// a firewall closes them is not known here
	open := []openServiceRow{}
	ids := make([]int64, 0, len(devices))
	byID := map[int64]*fleet.Device{}
	for i := range devices {
		if devices[i].Enabled {
			ids = append(ids, devices[i].ID)
			byID[devices[i].ID] = &devices[i]
		}
	}
	services, err := s.Store.OpenServices(r.Context(), ids)
	if err != nil {
		s.internal(w, err)
		return
	}
	for _, o := range services {
		if acks.Has("open-service", o.DeviceID, o.Name) {
			continue
		}
		d := byID[o.DeviceID]
		site := ""
		if d.SiteID != nil {
			site = siteName[*d.SiteID]
		}
		open = append(open, openServiceRow{ID: d.ID, Name: d.Name, Site: site, Service: o.Name, Port: o.Port})
	}
	// the routers' own DNS, by their last backups (queue 91)
	openDNS := []openDNSRow{}
	dns, err := s.Resolvers.Check(r.Context(), u, ids)
	if err != nil {
		s.internal(w, err)
		return
	}
	for i := range open {
		o := &open[i]
		if e, ok := dns.Services[o.ID][o.Service]; ok && e.Port == o.Port {
			o.Verdict, o.NoLink, o.CheckedAt = e.Verdict, e.NoLink, e.CheckedAt
			if u.AtLeast("operator") {
				o.Why = e.Why
			}
		}
	}
	// what is open first, what the firewall closes last
	rank := map[string]int{"open": 0, "unclear": 1, "unknown": 2, "": 2, "inside": 3, "closed": 4}
	sort.SliceStable(open, func(i, j int) bool { return rank[open[i].Verdict] < rank[open[j].Verdict] })
	vpnUsers, err := s.Store.VPNUsers(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	oldVPN, open6, missed := []oldVPNRow{}, []over6Row{}, []missedRow{}
	for _, id := range ids {
		d, site := byID[id], ""
		if d.SiteID != nil {
			site = siteName[*d.SiteID]
		}
		if m := dns.Missed[id]; len(m) > 0 {
			missed = append(missed, missedRow{ID: id, Name: d.Name, Site: site, Interfaces: m})
		}
		if x, ok := dns.Over6[id]; ok && !acks.Has("open-service", id, "ipv6") {
			row := over6Row{ID: id, Name: d.Name, Site: site, Over6: x}
			for _, p := range x.Services {
				row.Services = append(row.Services, fmt.Sprintf("%s (%d)", p.Name, p.Port))
			}
			if !u.AtLeast("operator") {
				row.Why = ""
			}
			open6 = append(open6, row)
		}
		for _, v := range dns.VPN[id] {
			if acks.Has("open-service", id, v.Service) {
				continue
			}
			if !u.AtLeast("operator") {
				v.Why = ""
			}
			row := oldVPNRow{ID: id, Name: d.Name, Site: site, OldVPN: v}
			row.count(vpnUsers[id], time.Now())
			oldVPN = append(oldVPN, row)
		}
	}
	for _, id := range ids {
		x, ok := dns.Open[id]
		if !ok || acks.Has("open-service", id, x.Service) {
			continue
		}
		if !u.AtLeast("operator") { // which rule: a router's configuration is theirs to read
			x.Why = ""
		}
		d := byID[id]
		site := ""
		if d.SiteID != nil {
			site = siteName[*d.SiteID]
		}
		openDNS = append(openDNS, openDNSRow{ID: id, Name: d.Name, Site: site, Resolver: x})
	}
	// certificates that end soon or have ended (SPEC M16.7)
	ending := []certRow{}
	certWarnDays := s.Settings.Int("certs.warn_days") // a certificate that ends within this many days is listed
	all, err := s.Store.Certs(r.Context(), ids, time.Now())
	if err != nil {
		s.internal(w, err)
		return
	}
	for _, c := range all {
		if c.DaysLeft > certWarnDays {
			break // the earliest end first
		}
		if acks.Has("certificate", c.DeviceID, c.Name) {
			continue
		}
		d := byID[c.DeviceID]
		site := ""
		if d.SiteID != nil {
			site = siteName[*d.SiteID]
		}
		ending = append(ending, certRow{ID: d.ID, Device: d.Name, Site: site, DeviceCert: c})
	}
	accounts, err := s.accountIssues(r.Context(), u, acks, byID, siteName)
	if err != nil {
		s.internal(w, err)
		return
	}
	cache := gapCache{}
	for _, d := range devices {
		site := ""
		if d.SiteID != nil {
			site = siteName[*d.SiteID]
		}
		if d.DeviceFlagged != nil && *d.DeviceFlagged && !acks.Has("flagged", d.ID, "") {
			flagged = append(flagged, flaggedRow{ID: d.ID, Name: d.Name, Site: site})
		}
		if d.RouterOS != nil {
			for i := range rows {
				if rows[i].Affects(*d.RouterOS) && !acks.Has("cve", d.ID, rows[i].ID) {
					rows[i].Devices = append(rows[i].Devices, cveDevice{ID: d.ID, Name: d.Name, Site: site, Installed: *d.RouterOS})
				}
			}
		}
		fixes, err := s.gap(r.Context(), cache, d.RouterOS)
		if err != nil {
			s.internal(w, err)
			return
		}
		if len(fixes) > 0 && !acks.HasRelease("patch-gap", d.ID, newestFix(fixes)) {
			gaps = append(gaps, gapRow{ID: d.ID, Name: d.Name, Site: site, Installed: *d.RouterOS, Branch: updates.Branch(*d.RouterOS), Fixes: fixes})
		}
	}
	// neighbours that are no device here: their version is all that is known of
	// them, so their CVEs would be lost (SPEC M16.9); not on a router's page
	unmanaged := []unmanagedRow{}
	if q["device"] == "" && len(rows) > 0 {
		cands, err := s.Store.Candidates(r.Context(), u)
		if err != nil {
			s.internal(w, err)
			return
		}
		for _, c := range cands {
			v, _ := routeros.SplitVersion(c.Version)
			if !c.MikroTik || v == "" {
				continue
			}
			row := unmanagedRow{Candidate: c, Installed: v, CVEs: []cveHit{}}
			for i := range rows {
				if rows[i].Affects(v) {
					rows[i].Neighbours = append(rows[i].Neighbours, cveNeighbour{Key: c.Key, Identity: c.Identity, Address: c.Address})
					row.CVEs = append(row.CVEs, cveHit{ID: rows[i].ID, Severity: rows[i].Severity, Score: rows[i].Score})
				}
			}
			if len(row.CVEs) > 0 {
				unmanaged = append(unmanaged, row)
			}
		}
		sort.SliceStable(unmanaged, func(i, j int) bool {
			a, b := unmanaged[i].CVEs[0], unmanaged[j].CVEs[0]
			if cves.Rank(a.Severity) != cves.Rank(b.Severity) {
				return cves.Rank(a.Severity) > cves.Rank(b.Severity)
			}
			return len(unmanaged[i].CVEs) > len(unmanaged[j].CVEs)
		})
	}
	if q["device"] != "" { // only what the router has
		mine := []cveRow{}
		for _, x := range rows {
			if len(x.Devices) > 0 {
				mine = append(mine, x)
			}
		}
		rows = mine
	}
	sort.SliceStable(gaps, func(i, j int) bool { return len(gaps[i].Fixes) > len(gaps[j].Fixes) })
	var feed updates.Status
	if s.Updates != nil {
		feed = s.Updates.Status()
	}
	var cveFeed cves.Status
	if s.CVEs != nil {
		cveFeed = s.CVEs.Status(r.Context())
	}
	ackList := []fleet.Ack{}
	for _, a := range acks {
		if a.Kind == fleet.RouterAccountKind && !u.AtLeast("admin") {
			continue
		}
		if q["device"] == "" || len(devices) == 1 && a.DeviceID == devices[0].ID {
			ackList = append(ackList, a)
		}
	}
	sort.Slice(ackList, func(i, j int) bool { return ackList[i].At > ackList[j].At })
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": ackList, "flagged": flagged, "openServices": open, "openDNS": openDNS, "dns": dns, "oldVPN": oldVPN, "openIPv6": open6, "missedUplinks": missed, "accounts": accounts, "accountsExpected": len(s.Settings.RouterAccounts()), "certificates": ending, "certWarnDays": certWarnDays, "cves": rows, "unmanaged": unmanaged, "patchGap": gaps, "feed": feed, "cveFeed": cveFeed})
}

// accountRow: an account on a router worth a look (queue 64).
type accountRow struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Site string `json:"site"`
	fleet.AccountIssue
}

// accountIssues: for admins only (nil else): who can sign in to a router is
// nothing for a viewer.
func (s *Server) accountIssues(ctx context.Context, u *auth.User, acks fleet.AckSet, byID map[int64]*fleet.Device, siteName map[int64]string) ([]accountRow, error) {
	if !u.AtLeast("admin") {
		return nil, nil
	}
	all, err := s.Store.RouterAccounts(ctx, u)
	if err != nil {
		return nil, err
	}
	out, expected := []accountRow{}, s.Settings.RouterAccounts()
	for _, a := range all {
		d := byID[a.DeviceID]
		if d == nil {
			continue
		}
		site := ""
		if d.SiteID != nil {
			site = siteName[*d.SiteID]
		}
		for _, x := range fleet.AccountIssues(a, expected) {
			if !acks.Has(fleet.RouterAccountKind, d.ID, x.AckRef) {
				out = append(out, accountRow{ID: d.ID, Name: d.Name, Site: site, AccountIssue: x})
			}
		}
	}
	return out, nil
}

// refreshFeeds: ask NVD and MikroTik now (operators and up; each feed once a
// minute). The answer says how each went; the patch gap's walk follows the
// version check in the background (feed.lastScan changes when it is over).
func (s *Server) refreshFeeds(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	outcome := func(err, off, soon error) string {
		switch {
		case err == nil:
			return "checked"
		case errors.Is(err, off):
			return "off"
		case errors.Is(err, soon):
			return "too soon"
		}
		return err.Error()
	}
	res := map[string]string{"cves": "off", "versions": "off"}
	if s.CVEs != nil {
		res["cves"] = outcome(s.CVEs.Sync(r.Context(), true), cves.ErrOff, cves.ErrTooSoon)
	}
	if s.Updates != nil {
		res["versions"] = outcome(s.Updates.Check(r.Context(), true), updates.ErrOff, updates.ErrTooSoon)
	}
	s.Store.Log(r.Context(), u, "security-refresh", "NVD and MikroTik feeds", "cves: "+res["cves"]+"; versions: "+res["versions"])
	writeJSON(w, http.StatusOK, res)
}

// gapCache: the patch gap of each installed version, read once per request.
type gapCache map[string][]updates.Fix

// gap: the security fixes released in the branch after installed (stored
// notes only; none without the version feed or for a pre-release).
func (s *Server) gap(ctx context.Context, cache gapCache, installed *string) ([]updates.Fix, error) {
	if installed == nil || s.Updates == nil || updates.Branch(*installed) == "" {
		return nil, nil
	}
	if fixes, ok := cache[*installed]; ok {
		return fixes, nil
	}
	fixes, err := s.Updates.Gap(ctx, *installed)
	if err != nil {
		return nil, err
	}
	cache[*installed] = fixes
	return fixes, nil
}

// cveCounts: per installed version, how many known CVEs and the worst
// severity among them (the "N CVE" badge, SPEC M9.1) — matched once per
// version in a request, however many routers run it.
type cveCounts map[string]cveCount

type cveCount struct {
	n   int
	max string
}

func (s *Server) cveCount(ctx context.Context, cache cveCounts, version *string) (int, string) {
	if s.CVEs == nil || version == nil {
		return 0, ""
	}
	c, ok := cache[*version]
	if !ok {
		if list, err := s.CVEs.Matching(ctx, *version); err == nil && len(list) > 0 {
			c = cveCount{len(list), list[0].Severity} // most severe first
		}
		cache[*version] = c
	}
	return c.n, c.max
}
