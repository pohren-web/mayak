package fleet

// Traffic history of every running interface (SPEC M3.5; ADR-0003, traffic
// tiers): the bytes since the previous poll, as the poller computes them
// for the live rates, kept per minute for 7 days and rolled up to 5 minutes
// (TrafficDays, default 30), hours (1 year) and days (5 years). Rows carry
// bytes and the milliseconds they cover, so an average over any span is
// exact; above the minute tier the highest rate of a minute is kept too.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

var (
	traffic1m = tier{"traffic_1m", time.Minute}
	traffic5m = tier{"traffic_5m", 5 * time.Minute}
	traffic1h = tier{"traffic_1h", time.Hour}
	traffic1d = tier{"traffic_1d", 24 * time.Hour}
)

const (
	trafficMinuteDays = 7
	// DefaultTrafficDays: the 5-minute traffic tier (TRAFFIC_RETENTION_DAYS)
	DefaultTrafficDays = 30
)

// TrafficRanges: chart ranges of the traffic history and the tier each
// reads (<= 360 points, 7 d 168, 30 d 720).
var TrafficRanges = map[string]struct {
	Span time.Duration
	tier tier
}{
	"1h": {time.Hour, traffic1m}, "6h": {6 * time.Hour, traffic1m}, "24h": {24 * time.Hour, traffic5m},
	"7d": {7 * 24 * time.Hour, traffic1h}, "30d": {30 * 24 * time.Hour, traffic1h},
}

// TrafficStep is the spacing of a traffic range's points.
func TrafficStep(rng string) time.Duration { return TrafficRanges[rng].tier.step }

// ValidIfaceName: an interface name as a query may carry it (RouterOS
// allows almost any text; control characters and long names never match).
func ValidIfaceName(s string) bool {
	return s != "" && len(s) <= 64 && !strings.ContainsFunc(s, unicode.IsControl)
}

const trafficSampleSQL = `INSERT INTO traffic_1m (device_id, iface, ts, rx, tx, ms)
	VALUES (?, (SELECT id FROM iface_names WHERE name = ?), ?, ?, ?, ?)
	ON CONFLICT (device_id, iface, ts) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx, ms = ms + excluded.ms`

// recordTraffic adds the bytes since the previous poll of each interface
// that has them (counters known and not gone back) to its minute. A port
// that is down and moved nothing is no row (a CRS326 has 26 ports, most of
// them empty); one that went down within the minute keeps what it moved.
// A running port with no bytes is a row: zero, not a hole.
func recordTraffic(ctx context.Context, tx querier, deviceID int64, ifaces []IfaceSnap) error {
	b := bucket(now(), traffic1m.step)
	for _, i := range ifaces {
		if i.RxBytes == nil || i.TxBytes == nil || i.Secs <= 0 || !ValidIfaceName(i.Name) {
			continue
		}
		if !i.Running && *i.RxBytes == 0 && *i.TxBytes == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO iface_names (name) VALUES (?) ON CONFLICT (name) DO NOTHING", i.Name); err != nil {
			return err
		}
		ms := max(int64(i.Secs*1000+0.5), 1)
		if _, err := tx.ExecContext(ctx, trafficSampleSQL, deviceID, i.Name, b, int64(*i.RxBytes), int64(*i.TxBytes), ms); err != nil {
			return err
		}
	}
	return nil
}

// The key is (device, interface, ts): "iface IN iface_names" lets SQLite
// seek to the time range of each interface instead of reading a device's
// whole history for every bucket (a day of rollup for 200 devices took 6
// minutes without it, TestTrafficStorageBudget).
//
// trafficRollupSQL: from the minute tier the peak is the highest minute
// rate; above it, the highest peak.
func trafficRollupSQL(from, to tier) string {
	ms := to.step.Milliseconds()
	peaks := "MAX(rx_peak), MAX(tx_peak)"
	if from == traffic1m {
		peaks = "MAX(rx * 8000.0 / ms), MAX(tx * 8000.0 / ms)"
	}
	return fmt.Sprintf(`INSERT INTO %[2]s (device_id, iface, ts, rx, tx, ms, rx_peak, tx_peak)
		SELECT device_id, iface, (ts / %[3]d) * %[3]d AS b, SUM(rx), SUM(tx), SUM(ms), %[4]s FROM %[1]s
		WHERE device_id IN (SELECT id FROM devices) AND iface IN (SELECT id FROM iface_names) AND ts >= ? AND ts < ?
		GROUP BY device_id, iface, b
		ON CONFLICT (device_id, iface, ts) DO UPDATE SET rx = excluded.rx, tx = excluded.tx, ms = excluded.ms,
		rx_peak = excluded.rx_peak, tx_peak = excluded.tx_peak`, from.table, to.table, ms, peaks)
}

var trafficRollups = []struct {
	from, to tier
	sql      string
}{
	{traffic1m, traffic5m, trafficRollupSQL(traffic1m, traffic5m)},
	{traffic5m, traffic1h, trafficRollupSQL(traffic5m, traffic1h)},
	{traffic1h, traffic1d, trafficRollupSQL(traffic1h, traffic1d)},
}

// rollupTraffic: as RollupMetrics, each tier from the one below, the
// position kept in settings after each bucket.
func (s *Store) rollupTraffic(ctx context.Context) error {
	for _, r := range trafficRollups {
		key := "metrics.rollup." + r.to.table
		var since sql.NullInt64
		err := s.DB.QueryRowContext(ctx, "SELECT CAST(value AS INTEGER) FROM settings WHERE key = ?", key).Scan(&since)
		if errors.Is(err, sql.ErrNoRows) {
			err = s.DB.QueryRowContext(ctx, "SELECT MIN(ts) FROM "+r.from.table).Scan(&since)
		}
		if err != nil {
			return err
		}
		if !since.Valid {
			continue
		}
		step := r.to.step.Milliseconds()
		current := bucket(now(), r.to.step)
		var rest breather
		for b := since.Int64 / step * step; b <= current; b += step {
			if err := rest.pause(ctx); err != nil {
				return err
			}
			if _, err := s.DB.ExecContext(ctx, r.sql, b, b+step); err != nil {
				return fmt.Errorf("rollup %s: %w", r.to.table, err)
			}
			if _, err := s.DB.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
				key, min(b+step, current)); err != nil {
				return err
			}
		}
	}
	return nil
}

func trafficPruneSQL(t tier) string {
	return fmt.Sprintf(`DELETE FROM %[1]s WHERE (device_id, iface, ts) IN
		(SELECT device_id, iface, ts FROM %[1]s WHERE device_id IN (SELECT id FROM devices)
		AND iface IN (SELECT id FROM iface_names) AND ts < ? LIMIT 5000)`, t.table)
}

// pruneTraffic: minutes 7 days, 5 minutes TrafficDays, hours a year (or
// longer), days 5 years (or longer).
func (s *Store) pruneTraffic(ctx context.Context) error {
	days := DefaultTrafficDays
	if s.TrafficDays != nil {
		if d := s.TrafficDays(); d > 0 {
			days = d
		}
	}
	for _, p := range []struct {
		t    tier
		days int
	}{{traffic1m, min(trafficMinuteDays, days)}, {traffic5m, days}, {traffic1h, max(days, hourTierDays)}, {traffic1d, max(days, dayTierDays)}} {
		cutoff := now().Add(-time.Duration(p.days) * 24 * time.Hour).UnixMilli()
		q := trafficPruneSQL(p.t)
		var rest breather
		for {
			res, err := s.DB.ExecContext(ctx, q, cutoff)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n < 5000 {
				break
			}
			if err := rest.pause(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

// TrafficPoint: one bucket of an interface's traffic, in bits per second.
type TrafficPoint struct {
	Ts     string   `json:"ts"` // bucket start, UTC
	Rx     float64  `json:"rx"` // average over the polled part of the bucket
	Tx     float64  `json:"tx"`
	RxPeak *float64 `json:"rxPeak"` // highest minute; null in the minute tier
	TxPeak *float64 `json:"txPeak"`
}

// TrafficPoints: an interface's traffic over a range ([] when unknown).
func (s *Store) TrafficPoints(ctx context.Context, deviceID int64, iface, rng string) ([]TrafficPoint, error) {
	out := []TrafficPoint{}
	r, ok := TrafficRanges[rng]
	if !ok || !ValidIfaceName(iface) {
		return out, nil
	}
	peaks := "rx_peak, tx_peak"
	if r.tier == traffic1m {
		peaks = "NULL, NULL"
	}
	since := bucket(now().Add(-r.Span), r.tier.step)
	rows, err := s.DB.QueryContext(ctx, "SELECT ts, rx * 8000.0 / ms, tx * 8000.0 / ms, "+peaks+" FROM "+r.tier.table+
		" WHERE device_id = ? AND iface = (SELECT id FROM iface_names WHERE name = ?) AND ts >= ? AND ms > 0 ORDER BY ts", deviceID, iface, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p TrafficPoint
		var ts int64
		if err := rows.Scan(&ts, &p.Rx, &p.Tx, &p.RxPeak, &p.TxPeak); err != nil {
			return nil, err
		}
		p.Ts = time.UnixMilli(ts).UTC().Format(time.DateTime)
		out = append(out, p)
	}
	return out, rows.Err()
}

// TrafficInterfaces: the interfaces of the device with any traffic history.
func (s *Store) TrafficInterfaces(ctx context.Context, deviceID int64) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT name FROM iface_names WHERE id IN
		(SELECT iface FROM traffic_1m WHERE device_id = ? UNION SELECT iface FROM traffic_1h WHERE device_id = ?) ORDER BY name`, deviceID, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// MonthStart: the first moment of the calendar month of t, in t's zone (the
// server's local time: a provider counts the month where it bills).
func MonthStart(t time.Time) time.Time {
	y, m, _ := t.Date()
	return time.Date(y, m, 1, 0, 0, 0, 0, t.Location())
}

// TrafficSince: the bytes an interface moved since from (SPEC M4.8: an LTE
// data plan's month). Whole hours from the hour tier up to where it was
// last rolled up, the rest from the minute tier (kept 7 days); the hour a
// month starts in is not split. Polls missed are bytes not counted: the
// counter is a lower bound, as any history of polls.
func (s *Store) TrafficSince(ctx context.Context, deviceID int64, iface string, from time.Time) (rx, tx int64, err error) {
	if !ValidIfaceName(iface) {
		return 0, 0, nil
	}
	fromMs := from.UnixMilli()
	var rolled sql.NullInt64
	err = s.DB.QueryRowContext(ctx, "SELECT CAST(value AS INTEGER) FROM settings WHERE key = ?", "metrics.rollup."+traffic1h.table).Scan(&rolled)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, 0, err
	}
	split := fromMs // nothing rolled up yet: all from the minute tier
	if rolled.Valid && rolled.Int64 > fromMs {
		split = rolled.Int64 / traffic1h.step.Milliseconds() * traffic1h.step.Milliseconds()
	}
	err = s.DB.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT SUM(rx) FROM traffic_1h WHERE device_id = ?1 AND iface = (SELECT id FROM iface_names WHERE name = ?2) AND ts >= ?3 AND ts < ?4), 0)
		+ COALESCE((SELECT SUM(rx) FROM traffic_1m WHERE device_id = ?1 AND iface = (SELECT id FROM iface_names WHERE name = ?2) AND ts >= ?4), 0),
		COALESCE((SELECT SUM(tx) FROM traffic_1h WHERE device_id = ?1 AND iface = (SELECT id FROM iface_names WHERE name = ?2) AND ts >= ?3 AND ts < ?4), 0)
		+ COALESCE((SELECT SUM(tx) FROM traffic_1m WHERE device_id = ?1 AND iface = (SELECT id FROM iface_names WHERE name = ?2) AND ts >= ?4), 0)`,
		deviceID, iface, fromMs, split).Scan(&rx, &tx)
	return rx, tx, err
}
