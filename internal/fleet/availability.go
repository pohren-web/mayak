package fleet

// Availability (queue 55, SPEC M3.5 / M17.2): how much of the time a router
// answered and each of its uplinks worked, and its outages. Every poll
// accounts for the time since the poll before it, by what it found. Not
// counted, as up or as down: time Mayak was not polling (stopped, the
// computer asleep, the router paused), an uplink while its router does not
// answer (its state is not known), an uplink switched off on the router.

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"sort"
	"time"

	"mayak/internal/auth"
)

// AvailabilityDays: how long the days and the outages are kept.
const AvailabilityDays = 400

// probeFresh: an uplink's last probe counts this long (one each 5 minutes).
const probeFresh = 12 * time.Minute

// deviceUp: what a poll's status says about reachability; known false: it
// says nothing (another device at the address, no usable credentials).
func deviceUp(status string) (up, known bool) {
	switch status {
	case "online", "not-accessible", "auth-failed", "key-changed":
		return true, true // it answers; that Mayak cannot read it is not an outage
	case "offline":
		return false, true
	}
	return false, false
}

// sincePoll: the time this poll accounts for: since the last check, 0 when
// Mayak was not polling in between.
func (s *Store) sincePoll(t Target, status string, lastCheck sql.NullInt64, at time.Time) time.Duration {
	if !lastCheck.Valid || status == "stale" || status == "unknown" || status == "disabled" {
		return 0
	}
	every := t.PollInterval
	if every <= 0 && s.PollEvery != nil {
		every = s.PollEvery()
	}
	d := at.Sub(time.UnixMilli(lastCheck.Int64))
	if d < 0 || d > max(every*5/2, 90*time.Second) { // as for "stale"
		return 0
	}
	return d
}

func recordAvailability(ctx context.Context, tx querier, t Target, snap Snapshot, since time.Duration, at time.Time) error {
	up, known := deviceUp(snap.Status)
	if known {
		if err := account(ctx, tx, t.ID, "", "offline", up, since, at); err != nil {
			return err
		}
	}
	if snap.Status != "online" || snap.Interfaces == nil {
		return nil
	}
	silent := map[string]bool{}
	rows, err := tx.QueryContext(ctx, "SELECT iface FROM uplink_probes WHERE device_id=? AND state='silent' AND at>=?", t.ID, at.Add(-probeFresh).UnixMilli())
	if err != nil {
		return err
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		silent[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, i := range snap.Interfaces {
		if !i.Uplink || i.Disabled || i.Name == "" {
			continue
		}
		kind := "down"
		if i.Running {
			kind = "silent"
		}
		if err := account(ctx, tx, t.ID, i.Name, kind, i.Running && !silent[i.Name], since, at); err != nil {
			return err
		}
	}
	// one switched off on the router, gone, or no uplink any more: over where it was last seen down
	_, err = tx.ExecContext(ctx, "UPDATE outages SET ended = 1 WHERE device_id=? AND iface<>'' AND ended=0 AND to_ts < ?", t.ID, at.UnixMilli())
	return err
}

// account adds the time to the day and opens, prolongs or ends the outage.
func account(ctx context.Context, tx querier, device int64, iface, kind string, up bool, since time.Duration, at time.Time) error {
	ms, ts := since.Milliseconds(), at.UnixMilli()
	upMs, downMs := ms, int64(0)
	if !up {
		upMs, downMs = 0, ms
	}
	if ms > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO availability (device_id, iface, day, up_ms, down_ms) VALUES (?,?,?,?,?)
			ON CONFLICT (device_id, iface, day) DO UPDATE SET up_ms = up_ms + excluded.up_ms, down_ms = down_ms + excluded.down_ms`,
			device, iface, at.Local().Format(time.DateOnly), upMs, downMs); err != nil {
			return err
		}
	}
	if up {
		// found up right after a poll: it came back now; after a pause of
		// Mayak nobody knows when: the outage ends where it was last seen
		_, err := tx.ExecContext(ctx, `UPDATE outages SET ended = 1, to_ts = CASE WHEN ? > 0 THEN ? ELSE to_ts END WHERE device_id=? AND iface=? AND ended=0`, ms, ts, device, iface)
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE outages SET to_ts = ?, down_ms = down_ms + ? WHERE device_id=? AND iface=? AND ended=0`, ts, downMs, device, iface)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO outages (device_id, iface, kind, from_ts, to_ts, down_ms) VALUES (?,?,?,?,?,?)`,
		device, iface, kind, ts-ms, ts, downMs)
	return err
}

// CameBack: device id -> when it last answered again after an outage (epoch
// ms), for the outages that ended after since. When Mayak was not polling at
// that moment, it is the last time the device was seen down.
func (s *Store) CameBack(ctx context.Context, since int64) (map[int64]int64, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT device_id, MAX(to_ts) FROM outages WHERE iface='' AND ended=1 AND to_ts>? GROUP BY device_id", since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var id, at int64
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = at
	}
	return out, rows.Err()
}

// PruneAvailability drops the days and the ended outages past AvailabilityDays.
func (s *Store) PruneAvailability(ctx context.Context) error {
	old := now().Add(-AvailabilityDays * 24 * time.Hour)
	if _, err := s.DB.ExecContext(ctx, "DELETE FROM availability WHERE day < ?", old.Local().Format(time.DateOnly)); err != nil {
		return err
	}
	if _, err := s.DB.ExecContext(ctx, "DELETE FROM routeros_changes WHERE at < ?", old.UnixMilli()); err != nil { // queue 76
		return err
	}
	if err := s.PruneTunnelEvents(ctx); err != nil {
		return err
	}
	if err := s.pruneCables(ctx, old.UnixMilli()); err != nil {
		return err
	}
	_, err := s.DB.ExecContext(ctx, "DELETE FROM outages WHERE to_ts < ?", old.UnixMilli())
	return err
}

// Availability: one router, uplink or site over a month.
type Availability struct {
	DeviceID int64    `json:"deviceId,omitempty"`
	Device   string   `json:"device,omitempty"`
	Iface    string   `json:"interface,omitempty"`
	Comment  *string  `json:"comment,omitempty"`
	SiteID   *int64   `json:"siteId"`
	Site     *string  `json:"site"`
	Percent  *float64 `json:"percent"` // nil: nothing counted; rounded down, so 100 is no outage at all
	Up       int64    `json:"upSeconds"`
	Down     int64    `json:"downSeconds"`
	Outages  int      `json:"outages"`
	Longest  int64    `json:"longestSeconds"`

	upMs, downMs int64
}

func (a *Availability) finish() {
	a.Up, a.Down = a.upMs/1000, a.downMs/1000
	if all := a.upMs + a.downMs; all > 0 {
		p := math.Floor(float64(a.upMs)/float64(all)*1e5) / 1e3
		a.Percent = &p
	}
}

// Outage: one run of polls that found it down. Seconds: its part while Mayak
// was polling.
type Outage struct {
	DeviceID int64   `json:"deviceId"`
	Device   string  `json:"device"`
	Site     *string `json:"site"`
	Iface    string  `json:"interface"`
	Kind     string  `json:"kind"`
	From     string  `json:"from"` // UTC
	To       string  `json:"to"`
	Seconds  int64   `json:"seconds"`
	Ongoing  bool    `json:"ongoing"`
}

type AvailabilityReport struct {
	Month   string         `json:"month"`
	From    string         `json:"from"`  // the month's start in the server's time, as UTC
	To      string         `json:"to"`    // its end, or now
	Since   *string        `json:"since"` // the first day anything was counted, ever; nil: nothing yet
	Sites   []Availability `json:"sites"`
	Routers []Availability `json:"routers"`
	Uplinks []Availability `json:"uplinks"`
	Outages []Outage       `json:"outages"` // the newest first
	More    bool           `json:"more"`    // more outages than listed
}

// outagesListed: at most this many in one report.
const outagesListed = 5000

// Availability of the routers u sees in the month (its first day, local time).
func (s *Store) Availability(ctx context.Context, u *auth.User, month time.Time) (*AvailabilityReport, error) {
	from := time.Date(month.Year(), month.Month(), 1, 0, 0, 0, 0, time.Local)
	to := from.AddDate(0, 1, 0)
	out := &AvailabilityReport{Month: from.Format("2006-01"), From: gapTime(from.UnixMilli()), To: gapTime(min(to.UnixMilli(), now().UnixMilli())),
		Sites: []Availability{}, Routers: []Availability{}, Uplinks: []Availability{}, Outages: []Outage{}}
	where, args := u.DeviceFilter("d")
	var since sql.NullString
	if err := s.DB.QueryRowContext(ctx, "SELECT MIN(a.day) FROM availability a JOIN devices d ON d.id = a.device_id WHERE "+where, args...).Scan(&since); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if since.Valid {
		out.Since = &since.String
	}
	type key struct {
		device int64
		iface  string
	}
	all := map[key]*Availability{}
	var order []key
	rows, err := s.DB.QueryContext(ctx, `SELECT a.device_id, a.iface, d.name, d.site_id, s.name, i.comment, SUM(a.up_ms), SUM(a.down_ms)
		FROM availability a JOIN devices d ON d.id = a.device_id LEFT JOIN sites s ON s.id = d.site_id
		LEFT JOIN interfaces i ON i.device_id = a.device_id AND i.name = a.iface AND a.iface <> ''
		WHERE a.day >= ? AND a.day < ? AND `+where+` GROUP BY a.device_id, a.iface ORDER BY s.name, d.name, a.iface`,
		append([]any{from.Format(time.DateOnly), to.Format(time.DateOnly)}, args...)...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a Availability
		if err := rows.Scan(&a.DeviceID, &a.Iface, &a.Device, &a.SiteID, &a.Site, &a.Comment, &a.upMs, &a.downMs); err != nil {
			rows.Close()
			return nil, err
		}
		k := key{a.DeviceID, a.Iface}
		all[k] = &a
		order = append(order, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = s.DB.QueryContext(ctx, `SELECT o.device_id, d.name, s.name, o.iface, o.kind, o.from_ts, o.to_ts, o.down_ms, o.ended OR NOT d.enabled
		FROM outages o JOIN devices d ON d.id = o.device_id LEFT JOIN sites s ON s.id = d.site_id
		WHERE o.to_ts >= ? AND o.from_ts < ? AND `+where+` ORDER BY o.from_ts DESC, o.id DESC`, append([]any{from.UnixMilli(), to.UnixMilli()}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var o Outage
		var f, t, down int64
		var ended bool
		if err := rows.Scan(&o.DeviceID, &o.Device, &o.Site, &o.Iface, &o.Kind, &f, &t, &down, &ended); err != nil {
			return nil, err
		}
		if a := all[key{o.DeviceID, o.Iface}]; a != nil {
			a.Outages++
			a.Longest = max(a.Longest, down/1000)
		}
		if len(out.Outages) == outagesListed {
			out.More = true
			continue
		}
		o.From, o.To, o.Seconds, o.Ongoing = gapTime(f), gapTime(t), down/1000, !ended
		out.Outages = append(out.Outages, o)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	sites := map[int64]*Availability{} // 0: routers without a site
	var siteOrder []int64
	for _, k := range order {
		a := all[k]
		a.finish()
		if k.iface != "" {
			out.Uplinks = append(out.Uplinks, *a)
			continue
		}
		out.Routers = append(out.Routers, *a)
		var id int64
		if a.SiteID != nil {
			id = *a.SiteID
		}
		x := sites[id]
		if x == nil {
			x = &Availability{SiteID: a.SiteID, Site: a.Site}
			sites[id] = x
			siteOrder = append(siteOrder, id)
		}
		x.upMs += a.upMs
		x.downMs += a.downMs
		x.Outages += a.Outages
		x.Longest = max(x.Longest, a.Longest)
	}
	for _, id := range siteOrder {
		sites[id].finish()
		out.Sites = append(out.Sites, *sites[id])
	}
	for _, list := range [][]Availability{out.Sites, out.Routers, out.Uplinks} { // the worst first
		sort.SliceStable(list, func(i, j int) bool { return pct(list[i]) < pct(list[j]) })
	}
	return out, nil
}

func pct(a Availability) float64 {
	if a.Percent == nil {
		return 101
	}
	return *a.Percent
}
