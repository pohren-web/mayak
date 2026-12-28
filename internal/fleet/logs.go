package fleet

// Syslog storage (SPEC M8.3): batched inserts, scoped queries, retention by
// age plus a per-device row cap so one noisy router cannot evict the others.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"mayak/internal/auth"
)

// LogRow is one stored message.
type LogRow struct {
	ID       int64   `json:"id"`
	TS       int64   `json:"ts"` // received, epoch ms
	DeviceID *int64  `json:"deviceId"`
	Device   *string `json:"device"` // device name
	SiteID   *int64  `json:"siteId"`
	Src      string  `json:"src"`
	Severity int     `json:"severity"`
	Facility *int    `json:"facility"`
	Host     *string `json:"host"`
	Topics   *string `json:"topics"`
	Message  string  `json:"message"`
	// ByAddr: attributed by the sender's address, not by the host name in
	// the message alone (only these reach the attack watch, REVIEW R1/R2).
	// Not stored.
	ByAddr bool `json:"-"`
	// ByName: attributed by the host name alone (REVIEW R17) — stored; the
	// Logs page marks such a line (anybody can write a router's name)
	ByName bool `json:"byName"`
}

// InsertLogs stores a batch in one transaction and fills the ids.
func (s *Store) InsertLogs(ctx context.Context, rows []LogRow) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, "INSERT INTO logs (ts, device_id, src, severity, facility, host, topics, message, by_name) VALUES (?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	type span struct{ first, last int64 }
	seen := map[int64]span{} // queue 61: only lines from an address of the device
	for i := range rows {
		r := &rows[i]
		if r.DeviceID != nil && !r.ByName {
			x, ok := seen[*r.DeviceID]
			if !ok {
				x = span{r.TS, r.TS}
			}
			seen[*r.DeviceID] = span{min(x.first, r.TS), max(x.last, r.TS)}
		}
		var byName any // NULL: no device
		if r.DeviceID != nil {
			byName = r.ByName
		}
		res, err := stmt.ExecContext(ctx, r.TS, r.DeviceID, r.Src, r.Severity, r.Facility, r.Host, r.Topics, r.Message, byName)
		if err != nil {
			return err
		}
		r.ID, _ = res.LastInsertId()
	}
	for id, x := range seen {
		if _, err := tx.ExecContext(ctx, `INSERT INTO log_seen (device_id, first_at, last_at) VALUES (?,?,?)
			ON CONFLICT (device_id) DO UPDATE SET last_at = MAX(last_at, excluded.last_at)`, id, x.first, x.last); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LogQuery filters the Logs page (all optional).
type LogQuery struct {
	Device   *int64
	Site     *int64
	Severity *int // this and more severe (0 = emergency only, 4 = warning and worse)
	Unknown  bool // only messages whose sender was not recognised
	Topic    string
	Text     string
	From, To int64 // epoch ms; 0 = open
	Before   int64 // id; 0 = newest
	Limit    int
}

// ListLogs returns the newest matching rows first. Messages of devices the
// user may not see are never returned; messages from unrecognised senders
// only to those who see every site and device (superadmin, admin of all).
func (s *Store) ListLogs(ctx context.Context, u *auth.User, q LogQuery) ([]LogRow, error) {
	scope, args := u.DeviceFilter("d")
	conds := []string{"(l.device_id IS NOT NULL AND " + scope + ")"}
	if u.Unrestricted() && u.SeesSiteless() {
		conds[0] = "(" + conds[0] + " OR l.device_id IS NULL)"
	}
	add := func(c string, a ...any) { conds, args = append(conds, c), append(args, a...) }
	if q.Device != nil {
		add("l.device_id = ?", *q.Device)
	}
	if q.Unknown {
		add("l.device_id IS NULL")
	}
	if q.Site != nil {
		add("d.site_id = ?", *q.Site)
	}
	if q.Severity != nil {
		add("l.severity <= ?", *q.Severity)
	}
	if q.Topic != "" {
		add(`l.topics LIKE ? ESCAPE '\'`, likeEscape(q.Topic))
	}
	if q.Text != "" {
		add(`(l.message LIKE ? ESCAPE '\' OR l.src = ? OR l.host LIKE ? ESCAPE '\')`, likeEscape(q.Text), q.Text, likeEscape(q.Text))
	}
	if q.From > 0 {
		add("l.ts >= ?", q.From)
	}
	if q.To > 0 {
		add("l.ts < ?", q.To)
	}
	if q.Before > 0 {
		add("l.id < ?", q.Before)
	}
	limit := q.Limit
	if limit <= 0 || limit > 100000 {
		limit = 200
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT l.id, l.ts, l.device_id, d.name, d.site_id, l.src, l.severity, l.facility, l.host, l.topics, l.message, COALESCE(l.by_name, 0)
		FROM logs l LEFT JOIN devices d ON d.id = l.device_id WHERE `+strings.Join(conds, " AND ")+
		fmt.Sprintf(" ORDER BY l.id DESC LIMIT %d", limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogRow{}
	for rows.Next() {
		var r LogRow
		if err := rows.Scan(&r.ID, &r.TS, &r.DeviceID, &r.Device, &r.SiteID, &r.Src, &r.Severity, &r.Facility, &r.Host, &r.Topics, &r.Message, &r.ByName); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PruneLogs drops messages older than days and, per device (and for the
// unrecognised senders together), all but the newest maxPerDevice. In
// batches with something between them (between; nil: a pause), so the write
// lock is never held for long and other writers get their turn (REVIEW S4,
// attack review A7: after a flood this ran for hours without a gap).
func (s *Store) PruneLogs(ctx context.Context, days, maxPerDevice int, between func(context.Context) error) (int64, error) {
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour).UnixMilli()
	total, err := s.deleteInBatches(ctx, between, logBatch, pruneLogsByAge, cutoff)
	if err != nil {
		return total, err
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT device_id FROM logs GROUP BY device_id HAVING COUNT(*) > ?", maxPerDevice)
	if err != nil {
		return total, err
	}
	var over []*int64
	for rows.Next() {
		var d *int64
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return total, err
		}
		over = append(over, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return total, err
	}
	for _, d := range over {
		n, _, err := s.TrimLogs(ctx, d, maxPerDevice, between)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// pruneLogsByAge: one batch of the pruning by age. No ORDER BY: with it
// SQLite walked the table by rowid instead of the index on ts, and the last
// batch of every pruning read the whole table under the write lock (REVIEW
// S14: 0.2 s for 2 million rows with a warm cache).
const pruneLogsByAge = "DELETE FROM logs WHERE id IN (SELECT id FROM logs WHERE ts < ? LIMIT ?)"

// TrimLogs keeps the newest keep messages of one device (nil: of the
// unrecognised senders together) and removes the older ones, in batches like
// PruneLogs. It returns how many it removed and how many are left.
func (s *Store) TrimLogs(ctx context.Context, device *int64, keep int, between func(context.Context) error) (removed, left int64, err error) {
	where, args := "device_id IS NULL", []any{}
	if device != nil {
		where, args = "device_id = ?", []any{*device}
	}
	// the id of the oldest row to keep; everything older goes
	var oldest int64
	err = s.DB.QueryRowContext(ctx, "SELECT id FROM logs WHERE "+where+" ORDER BY id DESC LIMIT 1 OFFSET ?", append(args[:len(args):len(args)], max(keep, 1)-1)...).Scan(&oldest)
	if errors.Is(err, sql.ErrNoRows) { // fewer than keep: nothing to remove
		err = s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM logs WHERE "+where, args...).Scan(&left)
		return 0, left, err
	}
	if err != nil {
		return 0, 0, err
	}
	removed, err = s.deleteInBatches(ctx, between, logBatch, "DELETE FROM logs WHERE id IN (SELECT id FROM logs WHERE "+where+" AND id < ? ORDER BY id LIMIT ?)", append(args[:len(args):len(args)], oldest)...)
	if err != nil {
		return removed, 0, err
	}
	err = s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM logs WHERE "+where, args...).Scan(&left)
	return removed, left, err
}

// LogCounts: how many messages each device has stored; key 0: the
// unrecognised senders together.
func (s *Store) LogCounts(ctx context.Context) (map[int64]int64, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT COALESCE(device_id, 0), COUNT(*) FROM logs GROUP BY device_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var id, n int64
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// Senders is what the receiver needs to recognise a device: every address a
// device answers from (its interface addresses and its host when that is an
// address) and its name.
type Sender struct {
	ID     int64
	SiteID *int64
	Name   string
	Host   string
	Addrs  []string
}

func (s *Store) Senders(ctx context.Context) ([]Sender, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT id, site_id, name, host FROM devices ORDER BY id")
	if err != nil {
		return nil, err
	}
	var out []Sender
	idx := map[int64]int{}
	for rows.Next() {
		var d Sender
		if err := rows.Scan(&d.ID, &d.SiteID, &d.Name, &d.Host); err != nil {
			rows.Close()
			return nil, err
		}
		idx[d.ID] = len(out)
		out = append(out, d)
	}
	rows.Close()
	rows, err = s.DB.QueryContext(ctx, "SELECT device_id, address FROM device_addresses")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var a string
		if err := rows.Scan(&id, &a); err != nil {
			return nil, err
		}
		if i, ok := idx[id]; ok {
			out[i].Addrs = append(out[i].Addrs, a)
		}
	}
	return out, rows.Err()
}
