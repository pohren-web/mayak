package fleet

// Metric history per ADR-0003 (REVIEW PERF-1): one wide row per device per
// 5 minutes, rolled up to hours and days. Each row keeps, per metric, the sum
// and number of samples (average = sum / n) and the extremes, so a rollup of
// rollups is exact. Timestamps: bucket start, epoch milliseconds UTC.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// MetricNames are the metrics kept in history (column prefixes in the tiers).
var MetricNames = []string{"cpu", "memory", "temperature", "voltage"}

type tier struct {
	table string
	step  time.Duration
}

var (
	tier5m = tier{"metrics_5m", 5 * time.Minute}
	tier1h = tier{"metrics_1h", time.Hour}
	tier1d = tier{"metrics_1d", 24 * time.Hour}
)

// Retention of the hour and day tiers; the 5-minute tier keeps
// METRICS_RETENTION_DAYS (default 90). A longer 5-minute retention raises them.
const (
	hourTierDays = 365
	dayTierDays  = 5 * 365
)

// now is the clock of the history (tests move it).
var now = time.Now

func bucket(t time.Time, step time.Duration) int64 {
	ms := step.Milliseconds()
	return t.UnixMilli() / ms * ms
}

// sampleSQL adds one sample per metric to the device's current 5-minute row.
var sampleSQL = func() string {
	cols, vals, sets := []string{"device_id", "ts"}, []string{"?", "?"}, []string{}
	for _, m := range MetricNames {
		cols = append(cols, m+"_sum", m+"_n", m+"_min", m+"_max")
		vals = append(vals, "?", "?", "?", "?")
		sets = append(sets,
			fmt.Sprintf("%[1]s_sum = CASE WHEN excluded.%[1]s_n = 0 THEN %[1]s_sum ELSE COALESCE(%[1]s_sum, 0) + excluded.%[1]s_sum END", m),
			fmt.Sprintf("%[1]s_n = %[1]s_n + excluded.%[1]s_n", m),
			fmt.Sprintf("%[1]s_min = CASE WHEN excluded.%[1]s_n = 0 THEN %[1]s_min WHEN %[1]s_min IS NULL THEN excluded.%[1]s_min ELSE MIN(%[1]s_min, excluded.%[1]s_min) END", m),
			fmt.Sprintf("%[1]s_max = CASE WHEN excluded.%[1]s_n = 0 THEN %[1]s_max WHEN %[1]s_max IS NULL THEN excluded.%[1]s_max ELSE MAX(%[1]s_max, excluded.%[1]s_max) END", m))
	}
	return "INSERT INTO metrics_5m (" + strings.Join(cols, ", ") + ") VALUES (" + strings.Join(vals, ", ") +
		") ON CONFLICT (device_id, ts) DO UPDATE SET " + strings.Join(sets, ", ")
}()

// recordSample stores one poll's values in the current 5-minute bucket: one
// row written per device per poll, one row kept per device per 5 minutes.
func recordSample(ctx context.Context, tx querier, deviceID int64, snap Snapshot) error {
	values := map[string]*float64{"cpu": snap.CPU, "memory": snap.Memory, "temperature": snap.Temperature, "voltage": snap.Voltage}
	args := []any{deviceID, bucket(now(), tier5m.step)}
	has := false
	for _, m := range MetricNames {
		if v := values[m]; v != nil {
			args = append(args, *v, 1, *v, *v)
			has = true
		} else {
			args = append(args, nil, 0, nil, nil)
		}
	}
	if snap.Health != nil {
		if err := recordSensors(ctx, tx, deviceID, snap.Health); err != nil {
			return err
		}
	}
	if err := recordSFP(ctx, tx, deviceID, snap.SFP); err != nil { // SPEC M3.5: SFP optics as sensors
		return err
	}
	if err := recordLTE(ctx, tx, deviceID, snap.LTE); err != nil { // SPEC M4.8: LTE signal as sensors
		return err
	}
	if err := recordWiFi(ctx, tx, deviceID, snap.WiFi); err != nil { // SPEC M4.5: the number of Wi-Fi clients
		return err
	}
	if err := recordTraffic(ctx, tx, deviceID, snap.Interfaces); err != nil { // SPEC M3.5
		return err
	}
	if !has {
		return nil
	}
	_, err := tx.ExecContext(ctx, sampleSQL, args...)
	return err
}

// rollupSQL recomputes the rows of `to` for the source rows in [?, ?).
// "device_id IN devices" lets SQLite walk the primary key device by device:
// the tiers have no index on ts (ADR-0003: it would add ~16 % to their size).
func rollupSQL(from, to tier) string {
	ms := to.step.Milliseconds()
	cols, sel, sets := []string{"device_id", "ts"}, []string{"device_id", fmt.Sprintf("(ts / %d) * %d AS b", ms, ms)}, []string{}
	for _, m := range MetricNames {
		cols = append(cols, m+"_sum", m+"_n", m+"_min", m+"_max")
		sel = append(sel, "SUM("+m+"_sum)", "SUM("+m+"_n)", "MIN("+m+"_min)", "MAX("+m+"_max)")
		for _, c := range []string{"_sum", "_n", "_min", "_max"} {
			sets = append(sets, m+c+" = excluded."+m+c)
		}
	}
	return "INSERT INTO " + to.table + " (" + strings.Join(cols, ", ") + ") SELECT " + strings.Join(sel, ", ") +
		" FROM " + from.table + " WHERE device_id IN (SELECT id FROM devices) AND ts >= ? AND ts < ? GROUP BY device_id, b ON CONFLICT (device_id, ts) DO UPDATE SET " + strings.Join(sets, ", ")
}

var (
	rollupHourSQL = rollupSQL(tier5m, tier1h)
	rollupDaySQL  = rollupSQL(tier1h, tier1d)
)

// RollupMetrics recomputes the hour and day rows from the bucket the last
// run stopped in (it was still filling) up to now — on the first run, from
// the oldest data. One statement per hour or day, and the position saved in
// settings after each, so a long backlog (a first start on a migrated
// database) never holds the write lock for long and resumes after a restart.
// Idempotent.
func (s *Store) RollupMetrics(ctx context.Context) error {
	for _, r := range []struct {
		from, to tier
		sql      string
	}{{tier5m, tier1h, rollupHourSQL}, {tier1h, tier1d, rollupDaySQL}} {
		key := "metrics.rollup." + r.to.table
		var since sql.NullInt64
		err := s.DB.QueryRowContext(ctx, "SELECT CAST(value AS INTEGER) FROM settings WHERE key = ?", key).Scan(&since)
		if errors.Is(err, sql.ErrNoRows) {
			err = s.DB.QueryRowContext(ctx, "SELECT MIN(ts) FROM "+r.from.table).Scan(&since) // once: a full scan
		}
		if err != nil {
			return err
		}
		if !since.Valid {
			continue // no data yet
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
			// a bucket before the current one is complete: 5-minute rows are
			// only ever written for "now"
			if _, err := s.DB.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
				key, min(b+step, current)); err != nil {
				return err
			}
		}
	}
	if err := s.rollupSensors(ctx); err != nil { // SPEC M3.5: the sensors' own tiers
		return err
	}
	return s.rollupTraffic(ctx) // SPEC M3.5: traffic per interface
}

// pruneSQL deletes up to 5000 rows older than ?, walking the primary key.
func pruneSQL(t tier) string {
	return fmt.Sprintf(`DELETE FROM %[1]s WHERE (device_id, ts) IN
		(SELECT device_id, ts FROM %[1]s WHERE device_id IN (SELECT id FROM devices) AND ts < ? LIMIT 5000)`, t.table)
}

// PruneMetrics drops history older than each tier's retention, in small
// batches so a large backlog never holds the write lock for long.
func (s *Store) PruneMetrics(ctx context.Context, days int) error {
	for _, p := range []struct {
		t    tier
		days int
	}{{tier5m, days}, {tier1h, max(days, hourTierDays)}, {tier1d, max(days, dayTierDays)}} {
		cutoff := now().Add(-time.Duration(p.days) * 24 * time.Hour).UnixMilli()
		q := pruneSQL(p.t)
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
	if err := s.pruneSensors(ctx, days); err != nil { // SPEC M3.5
		return err
	}
	if err := s.pruneTraffic(ctx); err != nil { // SPEC M3.5: its own 5-minute retention
		return err
	}
	if err := s.PruneAvailability(ctx); err != nil {
		return err
	}
	if err := s.pruneLinkQuality(ctx); err != nil { // SPEC M16.3: its own retention
		return err
	}
	return s.PruneUplinkTraffic(ctx) // SPEC M17.2: its own, longer retention
}

// ---- reading ---------------------------------------------------------------------

type Point struct {
	Ts    string   `json:"ts"` // bucket start, "YYYY-MM-DD HH:MM:SS" UTC like the other API times (REVIEW BUG-9)
	Value float64  `json:"value"`
	Min   *float64 `json:"min"`
	Max   *float64 `json:"max"`
}

// Ranges: chart ranges, their length and the tier they are read from. Up to a
// day: 5-minute buckets (<= 288 points); a week or a month: hours (<= 720) —
// never every raw sample (REVIEW BUG-16).
var Ranges = map[string]struct {
	Span time.Duration
	tier tier
}{
	"1h": {time.Hour, tier5m}, "6h": {6 * time.Hour, tier5m}, "24h": {24 * time.Hour, tier5m},
	"7d": {7 * 24 * time.Hour, tier1h}, "30d": {30 * 24 * time.Hour, tier1h},
}

// Step is the spacing of a range's points (the chart draws longer holes as gaps).
func Step(rng string) time.Duration { return Ranges[rng].tier.step }

func knownMetric(m string) bool {
	for _, x := range MetricNames {
		if x == m {
			return true
		}
	}
	return false
}

func (s *Store) Points(ctx context.Context, deviceID int64, metric, rng string) ([]Point, error) {
	if name := SensorName(metric); name != "" {
		return s.sensorPoints(ctx, deviceID, name, rng)
	}
	out := []Point{}
	r, ok := Ranges[rng]
	if !ok || !knownMetric(metric) {
		return out, nil
	}
	since := bucket(now().Add(-r.Span), r.tier.step)
	q := fmt.Sprintf("SELECT ts, %[1]s_sum / %[1]s_n, %[1]s_min, %[1]s_max FROM %[2]s WHERE device_id = ? AND ts >= ? AND %[1]s_n > 0 ORDER BY ts",
		metric, r.tier.table)
	rows, err := s.DB.QueryContext(ctx, q, deviceID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p Point
		var ts int64
		if err := rows.Scan(&ts, &p.Value, &p.Min, &p.Max); err != nil {
			return nil, err
		}
		p.Ts = time.UnixMilli(ts).UTC().Format(time.DateTime)
		out = append(out, p)
	}
	return out, rows.Err()
}

// AvailableMetrics: the metrics the device has any history of.
func (s *Store) AvailableMetrics(ctx context.Context, deviceID int64) ([]string, error) {
	sums := make([]string, len(MetricNames))
	for i, m := range MetricNames {
		sums[i] = "SUM(" + m + "_n)"
	}
	q := fmt.Sprintf("SELECT %[1]s FROM (SELECT * FROM metrics_5m WHERE device_id = ? UNION ALL SELECT * FROM metrics_1h WHERE device_id = ?)",
		strings.Join(sums, ", "))
	counts := make([]sql.NullInt64, len(MetricNames))
	dst := make([]any, len(counts))
	for i := range counts {
		dst[i] = &counts[i]
	}
	if err := s.DB.QueryRowContext(ctx, q, deviceID, deviceID).Scan(dst...); err != nil {
		return nil, err
	}
	out := []string{}
	for i, m := range MetricNames {
		if counts[i].Int64 > 0 {
			out = append(out, m)
		}
	}
	sensors, err := s.availableSensors(ctx, deviceID) // SPEC M3.5
	if err != nil {
		return nil, err
	}
	return append(out, sensors...), nil
}
