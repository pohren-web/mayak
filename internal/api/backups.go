package api

// Backups (SPEC M7): health of the fleet, schedules, backup now, view,
// download, compare, ZIP of the latest. Scoped like devices; schedules are
// changed by admins (the global one by admins of every site). What a backup
// says - view, download, compare, ZIP - is for admins only (the owner's
// decision of 2026-12-22, audit D12); operators make backups, and everyone
// sees the state of the backups of their routers.

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"mayak/internal/auth"
	"mayak/internal/backup"
	"mayak/internal/fleet"
	"mayak/internal/logrules"
	"mayak/internal/poller"
)

var backupIntervals = []int{0, 1, 2, 4, 6, 8, 10, 12, 24, 48, 168}

type backupRowView struct {
	fleet.BackupRow
	State    string          `json:"state"`
	Schedule *fleet.Schedule `json:"schedule"` // effective; nil: none
}

func (s *Server) backupsOn(w http.ResponseWriter) bool {
	if s.Backups == nil {
		writeError(w, http.StatusServiceUnavailable, "backups are not available")
		return false
	}
	return true
}

// mayReadBackups: the text of a configuration is for admins. Asked before a
// backup is looked up, so the answer does not tell which ids exist.
func mayReadBackups(w http.ResponseWriter, u *auth.User) bool {
	if !u.AtLeast("admin") {
		writeError(w, http.StatusForbidden, "only admins may open or download backups")
		return false
	}
	return true
}

func (s *Server) listBackupHealth(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.backupsOn(w) {
		return
	}
	rows, err := s.Store.BackupRows(r.Context(), u)
	if err != nil {
		s.fail(w, err)
		return
	}
	set, err := s.Store.ScheduleSet(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	now := time.Now()
	out := make([]backupRowView, 0, len(rows))
	for _, row := range rows {
		v := backupRowView{BackupRow: row}
		sc, ok := set.For(row.DeviceID, row.SiteID)
		if ok {
			v.Schedule = &sc
		}
		v.State = backup.Health(row, sc, ok, now)
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) listSchedules(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if _, ok := query(w, r); !ok || !s.backupsOn(w) {
		return
	}
	list, err := s.Store.Schedules(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []fleet.Schedule{}
	for _, sc := range list {
		switch sc.Scope {
		case "site":
			id := sc.RefID
			if !u.CanAccessSite(&id) {
				continue
			}
		case "device":
			if _, err := s.Store.GetDevice(r.Context(), u, sc.RefID); err != nil {
				continue
			}
		}
		out = append(out, sc)
	}
	writeJSON(w, http.StatusOK, out)
}

// scheduleAllowed: the global schedule belongs to admins of every site; a
// site's or device's to admins who see it.
// scheduleAllowed: who may set the schedule, what it is called in the
// activity log and the sites it is about (nil: global).
func (s *Server) scheduleAllowed(w http.ResponseWriter, r *http.Request, u *auth.User, scope string, ref int64) (string, []int64, bool) {
	switch scope {
	case "global":
		if !u.ManagesSites() {
			writeError(w, http.StatusForbidden, "only a superadmin or an admin of all sites sets the global schedule")
			return "", nil, false
		}
		return "global", nil, true
	case "site":
		if !u.ManagesDevices() || !u.CanAccessSite(&ref) || !s.Store.SiteExists(r.Context(), ref) {
			writeError(w, http.StatusForbidden, "forbidden")
			return "", nil, false
		}
		name, _ := s.Store.SiteName(r.Context(), ref)
		return "site " + name, fleet.At(&ref), true
	case "device":
		if !u.ManagesDevices() {
			writeError(w, http.StatusForbidden, "forbidden")
			return "", nil, false
		}
		d, err := s.Store.GetDevice(r.Context(), u, ref)
		if err != nil {
			s.fail(w, err)
			return "", nil, false
		}
		return "device " + d.Name, fleet.At(d.SiteID), true
	}
	writeError(w, http.StatusBadRequest, "scope must be global, site or device")
	return "", nil, false
}

func (s *Server) putSchedule(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.backupsOn(w) {
		return
	}
	var sc fleet.Schedule
	if !readJSON(w, r, &sc) {
		return
	}
	if sc.Scope == "global" {
		sc.RefID = 0
	}
	what, sites, ok := s.scheduleAllowed(w, r, u, sc.Scope, sc.RefID)
	if !ok {
		return
	}
	switch {
	case !slices.Contains(backupIntervals, sc.IntervalHours):
		writeError(w, http.StatusBadRequest, "intervalHours: 0 (none), 1, 2, 4, 6, 8, 10, 12, 24, 48 or 168")
		return
	case sc.StartMinute < 0 || sc.StartMinute > 1439:
		writeError(w, http.StatusBadRequest, "startMinute: 0-1439 (minutes after 00:00 UTC)")
		return
	case sc.KeepCount != nil && (*sc.KeepCount < 1 || *sc.KeepCount > 10000):
		writeError(w, http.StatusBadRequest, "keepCount: 1-10000 or null")
		return
	case sc.KeepDays != nil && (*sc.KeepDays < 1 || *sc.KeepDays > 3650):
		writeError(w, http.StatusBadRequest, "keepDays: 1-3650 or null")
		return
	}
	if err := s.Store.SetSchedule(r.Context(), sc); err != nil {
		s.fail(w, err)
		return
	}
	detail := "none"
	if sc.IntervalHours > 0 {
		detail = fmt.Sprintf("every %d h from %02d:%02d UTC", sc.IntervalHours, sc.StartMinute/60, sc.StartMinute%60)
	}
	if sc.KeepCount != nil {
		detail += fmt.Sprintf(", keep %d", *sc.KeepCount)
	}
	if sc.KeepDays != nil {
		detail += fmt.Sprintf(", keep %d days", *sc.KeepDays)
	}
	s.Store.LogAt(r.Context(), u, sites, "backup-schedule", what, detail)
	writeJSON(w, http.StatusOK, sc)
}

func (s *Server) deleteSchedule(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.backupsOn(w) {
		return
	}
	scope := r.PathValue("scope")
	ref, err := strconv.ParseInt(r.PathValue("ref"), 10, 64)
	if err != nil {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	what, sites, ok := s.scheduleAllowed(w, r, u, scope, ref)
	if !ok {
		return
	}
	if err := s.Store.DeleteSchedule(r.Context(), scope, ref); err != nil {
		s.fail(w, err)
		return
	}
	s.Store.LogAt(r.Context(), u, sites, "backup-schedule", what, "removed (inherits)")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) deviceBackups(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.backupsOn(w) {
		return
	}
	if _, err := s.Store.GetDevice(r.Context(), u, id); err != nil {
		s.fail(w, err)
		return
	}
	list, err := s.Store.ListBackups(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// backupNow: operators and up (SPEC M1.1). Only reads the router.
func (s *Server) backupNow(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !s.backupsOn(w) {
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
	switch {
	case s.Live && poller.IsDemo(t):
		writeError(w, http.StatusConflict, "demo device: never contacted in live mode")
		return
	case d.Method == "snmp":
		writeError(w, http.StatusConflict, "an SNMP-only device has no backups: the export needs SSH")
		return
	case !d.Enabled:
		writeError(w, http.StatusConflict, "the device is disabled")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	res, err := s.Backups.Now(ctx, t)
	if errors.Is(err, backup.ErrBusy) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-backup", d.Name, "failed: "+err.Error())
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	detail := "stored"
	if !res.Stored {
		detail = "unchanged since the latest"
	}
	if !res.Complete {
		detail += ", incomplete: " + res.Problem
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "device-backup", d.Name, detail)
	writeJSON(w, http.StatusOK, res)
}

// backupVisible loads a backup the user may see.
func (s *Server) backupVisible(w http.ResponseWriter, r *http.Request, u *auth.User, id int64) (*fleet.BackupMeta, string, *fleet.Device, bool) {
	b, text, err := s.Store.GetBackup(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return nil, "", nil, false
	}
	d, err := s.Store.GetDevice(r.Context(), u, b.DeviceID)
	if err != nil {
		if errors.Is(err, fleet.ErrForbidden) {
			writeError(w, http.StatusNotFound, "not found") // do not confirm it exists
			return nil, "", nil, false
		}
		s.fail(w, err)
		return nil, "", nil, false
	}
	return b, text, d, true
}

func (s *Server) getBackup(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !mayReadBackups(w, u) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok || !s.backupsOn(w) {
		return
	}
	q, ok := query(w, r, "download")
	if !ok {
		return
	}
	b, text, d, ok := s.backupVisible(w, r, u, id)
	if !ok {
		return
	}
	if q["download"] == "1" {
		name := backup.SafeFile(d.Name) + "_" + time.UnixMilli(b.CreatedAt).UTC().Format("2006-01-02_1504") + ".rsc"
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Write([]byte(text))
		s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "backup-download", d.Name, name)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"backup": b, "device": d.Name, "text": text})
}

// restoreFile: what it takes to put a router back from a copy (queue 155,
// SPEC M7.13): what the copy does not hold, the accounts the router had, and
// the file for the router itself (?download=1). Nothing goes to a router from
// here; a person takes the file there.
func (s *Server) restoreFile(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !mayReadBackups(w, u) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok || !s.backupsOn(w) {
		return
	}
	q, ok := query(w, r, "download")
	if !ok {
		return
	}
	b, text, d, ok := s.backupVisible(w, r, u, id)
	if !ok {
		return
	}
	if !b.Complete {
		writeError(w, http.StatusConflict, "this copy is incomplete: a router is not put back from it, take the newest complete one")
		return
	}
	taken, version := time.UnixMilli(b.CreatedAt).UTC(), "?"
	if b.RouterOS != nil {
		version = *b.RouterOS
	}
	name := "restore-" + backup.SafeFile(d.Name) + "_" + taken.Format("2006-01-02_1504") + ".rsc"
	if q["download"] == "1" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Write([]byte(backup.RestoreScript(text, fmt.Sprintf("%s, copy of %s UTC, RouterOS %s", d.Name, taken.Format("2006-01-02 15:04"), version))))
		s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "backup-restore-file", d.Name, name)
		return
	}
	accounts, err := s.Store.AccountsOf(r.Context(), d.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"backup": b, "device": d.Name, "deviceId": d.ID, "board": d.Board, "deviceMode": d.DeviceMode,
		"missing": backup.MissingOf(text), "accounts": accounts, "file": name})
}

func (s *Server) diffBackups(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !mayReadBackups(w, u) {
		return
	}
	if !s.backupsOn(w) {
		return
	}
	q, ok := query(w, r, "a", "b")
	if !ok {
		return
	}
	a, errA := strconv.ParseInt(q["a"], 10, 64)
	b, errB := strconv.ParseInt(q["b"], 10, 64)
	if errA != nil || errB != nil {
		writeError(w, http.StatusBadRequest, "a and b: backup ids")
		return
	}
	ma, ta, _, ok := s.backupVisible(w, r, u, a)
	if !ok {
		return
	}
	mb, tb, _, ok := s.backupVisible(w, r, u, b)
	if !ok {
		return
	}
	// queue 60: who changed it between the two, by the router's own log
	by, logged, err := s.Store.ChangedBy(r.Context(), ma.DeviceID, time.UnixMilli(ma.CheckedAt), time.UnixMilli(mb.CreatedAt))
	if err != nil {
		s.fail(w, err)
		return
	}
	if mb.DeviceID != ma.DeviceID {
		by, logged = nil, false
	}
	writeJSON(w, http.StatusOK, map[string]any{"a": ma, "b": mb, "lines": backup.Diff(ta, tb), "commands": backup.Changes(ta, tb), "notable": backup.NotableChanges(ta, tb),
		"changedBy": append([]logrules.Changer{}, by...), "logged": logged, "sameDevice": ma.DeviceID == mb.DeviceID})
}

type searchDevice struct {
	DeviceID int64   `json:"deviceId"`
	Name     string  `json:"name"`
	Site     *string `json:"site"`
}

type searchFound struct {
	searchDevice
	BackupID  int64              `json:"backupId"`
	CheckedAt int64              `json:"checkedAt"`
	Total     int                `json:"total"`
	Hits      []backup.Statement `json:"hits"` // the first searchHits
}

// searchHits: the most commands shown of one router.
const searchHits = 20

// searchBackups (queue 59): which routers have a text in their newest
// complete backup, and which do not. A POST that changes nothing: what is
// looked for may be a secret and must not end up in an address; for the same
// reason the activity log has only the numbers. No router is asked.
func (s *Server) searchBackups(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !mayReadBackups(w, u) || !s.backupsOn(w) {
		return
	}
	var in struct {
		Q string `json:"q"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Q = strings.TrimSpace(in.Q)
	if n := utf8.RuneCountInString(in.Q); n < 2 || n > 200 || strings.ContainsAny(in.Q, "\x00\r\n") {
		writeError(w, http.StatusBadRequest, "q: 2 to 200 characters on one line")
		return
	}
	devices, err := s.Store.BackupRows(r.Context(), u)
	if err != nil {
		s.fail(w, err)
		return
	}
	found, missing, none := []searchFound{}, []searchDevice{}, []searchDevice{}
	read := map[int64]bool{}
	err = s.Store.EachLatest(r.Context(), u, func(b fleet.LatestBackup) {
		read[b.ID] = true
		d := searchDevice{b.ID, b.Name, b.Site}
		if hits, n := backup.Find(b.Text, in.Q, searchHits); n > 0 {
			found = append(found, searchFound{d, b.BackupID, b.CheckedAt, n, hits})
		} else {
			missing = append(missing, d)
		}
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, d := range devices {
		if !read[d.DeviceID] {
			none = append(none, searchDevice{d.DeviceID, d.Name, d.Site})
		}
	}
	s.Store.LogAt(r.Context(), u, nil, "backup-search", "", fmt.Sprintf("found on %d of %d routers with a backup", len(found), len(read)))
	writeJSON(w, http.StatusOK, map[string]any{"found": found, "notFound": missing, "noBackup": none})
}

// latestZip: the newest complete backup of every visible device as
// <site>/<device>_<date>.rsc (_unassigned: no site), M7.7.
func (s *Server) latestZip(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !mayReadBackups(w, u) {
		return
	}
	if _, ok := query(w, r); !ok || !s.backupsOn(w) {
		return
	}
	list, err := s.Store.LatestComplete(r.Context(), u)
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="mayak-backups-`+time.Now().UTC().Format("2006-01-02")+`.zip"`)
	devices := make([]fleet.DeviceName, len(list))
	for i, l := range list {
		devices[i] = l.DeviceName
	}
	names := backup.FileNames(devices)
	zw := zip.NewWriter(w)
	for _, l := range list {
		at := time.UnixMilli(l.CreatedAt).UTC()
		f, err := zw.CreateHeader(&zip.FileHeader{Name: names[l.ID] + "_" + at.Format("2006-01-02") + ".rsc",
			Method: zip.Deflate, Modified: at})
		if err != nil {
			return
		}
		f.Write([]byte(l.Text))
	}
	zw.Close()
	s.Store.Log(r.Context(), u, "backups-download", "", fmt.Sprintf("%d devices (ZIP)", len(list)))
}
