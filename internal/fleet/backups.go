package fleet

// Configuration backups (SPEC M7): storage without duplicates, schedules,
// pruning, and the data of the health report.

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"mayak/internal/auth"
)

// BackupMeta: a backup without its content.
type BackupMeta struct {
	ID        int64   `json:"id"`
	DeviceID  int64   `json:"deviceId"`
	CreatedAt int64   `json:"createdAt"`
	CheckedAt int64   `json:"checkedAt"`
	RouterOS  *string `json:"routeros"`
	SHA256    string  `json:"sha256"`
	Size      int     `json:"size"`
	Complete  bool    `json:"complete"`
	Problem   *string `json:"problem"`
	Trigger   string  `json:"trigger"`
}

const backupCols = "id, device_id, created_at, checked_at, routeros, sha256, size, complete, problem, trigger"

func scanBackup(r scanner) (BackupMeta, error) {
	var b BackupMeta
	err := r.Scan(&b.ID, &b.DeviceID, &b.CreatedAt, &b.CheckedAt, &b.RouterOS, &b.SHA256, &b.Size, &b.Complete, &b.Problem, &b.Trigger)
	return b, err
}

func gz(s string) []byte {
	var buf bytes.Buffer
	w, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	w.Write([]byte(s))
	w.Close()
	return buf.Bytes()
}

func gunzip(b []byte) (string, error) {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	out, err := io.ReadAll(io.LimitReader(r, 64<<20))
	return string(out), err
}

// NewBackup is an export to store.
type NewBackup struct {
	DeviceID          int64
	Text              string
	RouterOS, Problem string
	SHA256            string
	Size              int
	Complete          bool
	Trigger           string // schedule | manual
	At                time.Time
}

// SaveBackup stores an export, or — when it equals the device's latest
// backup — only refreshes that one's checked_at (M7.1). stored=false in that
// case.
func (s *Store) SaveBackup(ctx context.Context, b NewBackup) (id int64, stored bool, err error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	var lastID int64
	var lastSum string
	var lastComplete bool
	err = tx.QueryRowContext(ctx, "SELECT id, sha256, complete FROM backups WHERE device_id=? ORDER BY id DESC LIMIT 1", b.DeviceID).
		Scan(&lastID, &lastSum, &lastComplete)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	at := b.At.UnixMilli()
	if err == nil && lastSum == b.SHA256 && lastComplete == b.Complete {
		if _, err := tx.ExecContext(ctx, "UPDATE backups SET checked_at=? WHERE id=?", at, lastID); err != nil {
			return 0, false, err
		}
		return lastID, false, tx.Commit()
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO backups (device_id, created_at, checked_at, routeros, sha256, size, complete, problem, trigger, content)
		VALUES (?,?,?,?,?,?,?,?,?,?)`, b.DeviceID, at, at, nullStr(b.RouterOS), b.SHA256, b.Size, b.Complete, nullStr(b.Problem), b.Trigger, gz(b.Text))
	if err != nil {
		return 0, false, err
	}
	id, _ = res.LastInsertId()
	return id, true, tx.Commit()
}

// CompleteBefore: the newest complete backup of the device older than the
// backup before, with its text; nil when there is none.
func (s *Store) CompleteBefore(ctx context.Context, deviceID, before int64) (*BackupMeta, string, error) {
	var id int64
	err := s.DB.QueryRowContext(ctx, "SELECT id FROM backups WHERE device_id=? AND id<? AND complete=1 ORDER BY id DESC LIMIT 1", deviceID, before).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	return s.GetBackup(ctx, id)
}

// SetBackupAttempt records the outcome of the latest attempt ("" = success).
func (s *Store) SetBackupAttempt(ctx context.Context, deviceID int64, at time.Time, errMsg string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO backup_state (device_id, last_attempt, last_error) VALUES (?,?,?)
		ON CONFLICT (device_id) DO UPDATE SET last_attempt=excluded.last_attempt, last_error=excluded.last_error`,
		deviceID, at.UnixMilli(), nullStr(errMsg))
	return err
}

func (s *Store) ListBackups(ctx context.Context, deviceID int64) ([]BackupMeta, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT "+backupCols+" FROM backups WHERE device_id=? ORDER BY id DESC", deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupMeta{}
	for rows.Next() {
		b, err := scanBackup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// GetBackup returns a backup and its text; the caller checks that the user
// may see the device.
func (s *Store) GetBackup(ctx context.Context, id int64) (*BackupMeta, string, error) {
	var raw []byte
	var b BackupMeta
	err := s.DB.QueryRowContext(ctx, "SELECT "+backupCols+", content FROM backups WHERE id=?", id).
		Scan(&b.ID, &b.DeviceID, &b.CreatedAt, &b.CheckedAt, &b.RouterOS, &b.SHA256, &b.Size, &b.Complete, &b.Problem, &b.Trigger, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", fail(ErrNotFound, "not found")
	}
	if err != nil {
		return nil, "", err
	}
	text, err := gunzip(raw)
	return &b, text, err
}

// PruneBackups applies a retention (M7.4): at most keepCount backups and none
// older than keepDays (by the last time the router still had it). The newest
// complete backup always stays.
func (s *Store) PruneBackups(ctx context.Context, deviceID int64, keepCount, keepDays *int, now time.Time) (int64, error) {
	if keepCount == nil && keepDays == nil {
		return 0, nil
	}
	conds := []string{}
	args := []any{deviceID, deviceID}
	if keepCount != nil {
		conds = append(conds, "id NOT IN (SELECT id FROM backups WHERE device_id=? ORDER BY id DESC LIMIT ?)")
		args = append(args, deviceID, *keepCount)
	}
	if keepDays != nil {
		conds = append(conds, "checked_at < ?")
		args = append(args, now.Add(-time.Duration(*keepDays)*24*time.Hour).UnixMilli())
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM backups WHERE device_id=?
		AND id IS NOT (SELECT MAX(id) FROM backups WHERE device_id=? AND complete=1)
		AND (`+strings.Join(conds, " OR ")+`)`, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---- schedules -----------------------------------------------------------------

// Schedule: when and how long. IntervalHours 0 = explicitly no backups.
type Schedule struct {
	Scope         string `json:"scope"` // global | site | device
	RefID         int64  `json:"refId"`
	IntervalHours int    `json:"intervalHours"`
	StartMinute   int    `json:"startMinute"` // after 00:00 UTC
	KeepCount     *int   `json:"keepCount"`
	KeepDays      *int   `json:"keepDays"`
}

func (s *Store) Schedules(ctx context.Context) ([]Schedule, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT scope, ref_id, interval_hours, start_minute, keep_count, keep_days FROM backup_schedules ORDER BY scope, ref_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Schedule{}
	for rows.Next() {
		var sc Schedule
		if err := rows.Scan(&sc.Scope, &sc.RefID, &sc.IntervalHours, &sc.StartMinute, &sc.KeepCount, &sc.KeepDays); err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

func (s *Store) SetSchedule(ctx context.Context, sc Schedule) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO backup_schedules (scope, ref_id, interval_hours, start_minute, keep_count, keep_days)
		VALUES (?,?,?,?,?,?) ON CONFLICT (scope, ref_id) DO UPDATE SET interval_hours=excluded.interval_hours,
		start_minute=excluded.start_minute, keep_count=excluded.keep_count, keep_days=excluded.keep_days`,
		sc.Scope, sc.RefID, sc.IntervalHours, sc.StartMinute, sc.KeepCount, sc.KeepDays)
	return err
}

func (s *Store) DeleteSchedule(ctx context.Context, scope string, ref int64) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM backup_schedules WHERE scope=? AND ref_id=?", scope, ref)
	return err
}

// ScheduleSet resolves the effective schedule of a device (M7.3).
type ScheduleSet map[string]Schedule // key: scope + "/" + id

func (s *Store) ScheduleSet(ctx context.Context) (ScheduleSet, error) {
	list, err := s.Schedules(ctx)
	if err != nil {
		return nil, err
	}
	set := ScheduleSet{}
	for _, sc := range list {
		set[key(sc.Scope, sc.RefID)] = sc
	}
	return set, nil
}

func key(scope string, id int64) string { return scope + "/" + strconv.FormatInt(id, 10) }

// For: the device's own schedule, else its site's, else the global one.
func (set ScheduleSet) For(deviceID int64, siteID *int64) (Schedule, bool) {
	if sc, ok := set[key("device", deviceID)]; ok {
		return sc, true
	}
	if siteID != nil {
		if sc, ok := set[key("site", *siteID)]; ok {
			return sc, true
		}
	}
	sc, ok := set[key("global", 0)]
	return sc, ok
}

// ---- health ------------------------------------------------------------------

// BackupRow: one device in the health report (M7.5).
type BackupRow struct {
	DeviceID    int64       `json:"deviceId"`
	Name        string      `json:"name"`
	SiteID      *int64      `json:"siteId"`
	Site        *string     `json:"site"`
	Method      string      `json:"method"`
	Enabled     bool        `json:"enabled"`
	Latest      *BackupMeta `json:"latest"`
	LastGood    *int64      `json:"lastGood"` // checked_at of the newest complete backup
	Count       int         `json:"count"`
	LastAttempt *int64      `json:"lastAttempt"`
	LastError   *string     `json:"lastError"`
}

func (s *Store) BackupRows(ctx context.Context, u *auth.User) ([]BackupRow, error) {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name, d.site_id, s.name, d.method, d.enabled,
		(SELECT COUNT(*) FROM backups b WHERE b.device_id = d.id),
		(SELECT MAX(checked_at) FROM backups b WHERE b.device_id = d.id AND b.complete = 1),
		st.last_attempt, st.last_error
		FROM devices d LEFT JOIN sites s ON s.id = d.site_id LEFT JOIN backup_state st ON st.device_id = d.id
		WHERE `+where+` ORDER BY s.name, d.name`, args...)
	if err != nil {
		return nil, err
	}
	out := []BackupRow{}
	for rows.Next() {
		var r BackupRow
		if err := rows.Scan(&r.DeviceID, &r.Name, &r.SiteID, &r.Site, &r.Method, &r.Enabled, &r.Count, &r.LastGood, &r.LastAttempt, &r.LastError); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Count == 0 {
			continue
		}
		b, err := scanBackup(s.DB.QueryRowContext(ctx, "SELECT "+backupCols+" FROM backups WHERE device_id=? ORDER BY id DESC LIMIT 1", out[i].DeviceID))
		if err != nil {
			return nil, err
		}
		out[i].Latest = &b
	}
	return out, nil
}

// LatestComplete: the newest complete backup of every device the user sees
// (the ZIP download, M7.7).
func (s *Store) LatestComplete(ctx context.Context, u *auth.User) ([]LatestBackup, error) {
	var out []LatestBackup
	err := s.EachLatest(ctx, u, func(b LatestBackup) { out = append(out, b) })
	return out, err
}

// EachLatest gives fn the newest complete backup of every device the user
// sees, one text at a time (queue 59: a search over the fleet).
func (s *Store) EachLatest(ctx context.Context, u *auth.User, fn func(b LatestBackup)) error {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name, s.name, b.id, b.created_at, b.checked_at, b.content FROM devices d
		LEFT JOIN sites s ON s.id = d.site_id
		JOIN backups b ON b.id = (SELECT MAX(id) FROM backups WHERE device_id = d.id AND complete = 1)
		WHERE `+where+` ORDER BY s.name, d.name, d.id`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var l LatestBackup
		var raw []byte
		if err := rows.Scan(&l.ID, &l.Name, &l.Site, &l.BackupID, &l.CreatedAt, &l.CheckedAt, &raw); err != nil {
			return err
		}
		if l.Text, err = gunzip(raw); err != nil {
			return err
		}
		fn(l)
	}
	return rows.Err()
}

// LatestIDs: the newest complete backup of every device u sees, without its
// text, by device.
func (s *Store) LatestIDs(ctx context.Context, u *auth.User) (map[int64]LatestBackup, error) {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, b.id, b.created_at, b.checked_at FROM devices d
		JOIN backups b ON b.id = (SELECT MAX(id) FROM backups WHERE device_id = d.id AND complete = 1) WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]LatestBackup{}
	for rows.Next() {
		var l LatestBackup
		if err := rows.Scan(&l.ID, &l.BackupID, &l.CreatedAt, &l.CheckedAt); err != nil {
			return nil, err
		}
		out[l.ID] = l
	}
	return out, rows.Err()
}

// DeviceName: a device with the name of its site (nil: none).
type DeviceName struct {
	ID   int64
	Name string
	Site *string
}

// DeviceNames: every device, for the names of the mirror's files.
func (s *Store) DeviceNames(ctx context.Context) ([]DeviceName, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT d.id, d.name, s.name FROM devices d LEFT JOIN sites s ON s.id = d.site_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceName
	for rows.Next() {
		var d DeviceName
		if err := rows.Scan(&d.ID, &d.Name, &d.Site); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

type LatestBackup struct {
	DeviceName
	BackupID  int64
	CreatedAt int64
	CheckedAt int64 // when the router last had it
	Text      string
}

// BackupAttempt: the latest try of a device. Failed: nothing was read or
// stored (an incomplete export is stored: a retry would bring the same one).
type BackupAttempt struct {
	At     int64 // epoch ms
	Failed bool
}

// BackupAttempts: device id -> its latest attempt.
func (s *Store) BackupAttempts(ctx context.Context) (map[int64]BackupAttempt, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT device_id, last_attempt, COALESCE(last_error, '') <> '' AND last_error NOT LIKE 'incomplete export:%' FROM backup_state")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]BackupAttempt{}
	for rows.Next() {
		var id int64
		var a BackupAttempt
		if err := rows.Scan(&id, &a.At, &a.Failed); err != nil {
			return nil, err
		}
		out[id] = a
	}
	return out, rows.Err()
}

// SiteName: the name of a site (for folders).
func (s *Store) SiteName(ctx context.Context, id int64) (string, error) {
	var n string
	err := s.DB.QueryRowContext(ctx, "SELECT name FROM sites WHERE id=?", id).Scan(&n)
	return n, err
}

// RecheckBackups runs check over every stored backup and saves what it says
// (completeness rules may improve between versions, M7.2). In pages of 100.
func (s *Store) RecheckBackups(ctx context.Context, check func(text string) (complete bool, problem, routeros string)) (int, error) {
	var last int64
	n := 0
	for {
		rows, err := s.DB.QueryContext(ctx, "SELECT id, content FROM backups WHERE id > ? ORDER BY id LIMIT 100", last)
		if err != nil {
			return n, err
		}
		type item struct {
			id   int64
			text string
		}
		var page []item
		for rows.Next() {
			var it item
			var raw []byte
			if err := rows.Scan(&it.id, &raw); err != nil {
				rows.Close()
				return n, err
			}
			if it.text, err = gunzip(raw); err != nil {
				rows.Close()
				return n, err
			}
			page = append(page, it)
		}
		rows.Close()
		if len(page) == 0 {
			return n, nil
		}
		for _, it := range page {
			complete, problem, ver := check(it.text)
			if _, err := s.DB.ExecContext(ctx, "UPDATE backups SET complete=?, problem=?, routeros=COALESCE(?, routeros) WHERE id=?",
				complete, nullStr(problem), nullStr(ver), it.id); err != nil {
				return n, err
			}
			n++
			last = it.id
		}
	}
}

// Setting / SetSetting: plain key-value rows of the settings table.
func (s *Store) Setting(ctx context.Context, key string) string {
	var v string
	s.DB.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", key).Scan(&v)
	return v
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.DB.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", key, value)
	return err
}
