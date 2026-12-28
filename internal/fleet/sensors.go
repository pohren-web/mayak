package fleet

// History of every /system health sensor (SPEC M3.5; ADR-0003 "sensor_5m"):
// narrow rows (device, sensor, bucket) beside the wide metrics_* rows, in the
// same tiers, rolled up and pruned with them. Only sensors with a number and
// a unit; states ("ok", "fail") are shown live, not kept.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"
)

var (
	sensor5m = tier{"sensor_5m", 5 * time.Minute}
	sensor1h = tier{"sensor_1h", time.Hour}
	sensor1d = tier{"sensor_1d", 24 * time.Hour}
)

// SensorPrefix: a sensor's history is asked for as metric "sensor:<name>".
const SensorPrefix = "sensor:"

var (
	sensorUnits = map[string]bool{"C": true, "V": true, "A": true, "W": true, "RPM": true, "%": true}
	sensorRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
)

// SensorName: the sensor of a "sensor:<name>" metric ("" if it is none).
// SFP readings are sensors too: "sensor:sfp.<default-name>.<reading>" (sfp.go),
// and so is the LTE signal: "sensor:lte.<default-name>.<reading>" (lte.go),
// and the number of Wi-Fi clients: "sensor:wifi.clients" (wifi.go).
func SensorName(metric string) string {
	if len(metric) > len(SensorPrefix) && metric[:len(SensorPrefix)] == SensorPrefix {
		if n := metric[len(SensorPrefix):]; sensorRe.MatchString(n) || sfpSensorRe.MatchString(n) || lteSensorRe.MatchString(n) || n == WiFiClientsSensor {
			return n
		}
	}
	return ""
}

const sensorSampleSQL = `INSERT INTO sensor_5m (device_id, sensor, ts, sum, n, min, max)
	VALUES (?, (SELECT id FROM sensor_names WHERE name = ?), ?, ?, 1, ?, ?)
	ON CONFLICT (device_id, sensor, ts) DO UPDATE SET sum = sum + excluded.sum, n = n + 1,
	min = MIN(min, excluded.min), max = MAX(max, excluded.max)`

// recordSensors adds this poll's numeric sensors to their 5-minute rows.
func recordSensors(ctx context.Context, tx querier, deviceID int64, list []HealthSensor) error {
	b := bucket(now(), sensor5m.step)
	for _, h := range list {
		if !sensorUnits[h.Type] || !sensorRe.MatchString(h.Name) {
			continue
		}
		v, err := strconv.ParseFloat(h.Value, 64)
		if err != nil {
			continue
		}
		// the sensor's number (sensor_names): made once, by its first sample
		if _, err := tx.ExecContext(ctx, "INSERT INTO sensor_names (name) VALUES (?) ON CONFLICT (name) DO NOTHING", h.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, sensorSampleSQL, deviceID, h.Name, b, v, v, v); err != nil {
			return err
		}
	}
	return nil
}

func sensorRollupSQL(from, to tier) string {
	ms := to.step.Milliseconds()
	return fmt.Sprintf(`INSERT INTO %[2]s (device_id, sensor, ts, sum, n, min, max)
		SELECT device_id, sensor, (ts / %[3]d) * %[3]d AS b, SUM(sum), SUM(n), MIN(min), MAX(max) FROM %[1]s
		WHERE device_id IN (SELECT id FROM devices) AND sensor IN (SELECT id FROM sensor_names) AND ts >= ? AND ts < ?
		GROUP BY device_id, sensor, b
		ON CONFLICT (device_id, sensor, ts) DO UPDATE SET sum = excluded.sum, n = excluded.n, min = excluded.min, max = excluded.max`,
		from.table, to.table, ms)
}

var (
	sensorRollupHourSQL = sensorRollupSQL(sensor5m, sensor1h)
	sensorRollupDaySQL  = sensorRollupSQL(sensor1h, sensor1d)
)

// rollupSensors: as RollupMetrics, with its own positions in settings.
func (s *Store) rollupSensors(ctx context.Context) error {
	for _, r := range []struct {
		from, to tier
		sql      string
	}{{sensor5m, sensor1h, sensorRollupHourSQL}, {sensor1h, sensor1d, sensorRollupDaySQL}} {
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

// pruneSensors: as PruneMetrics, the same retention per tier.
func (s *Store) pruneSensors(ctx context.Context, days int) error {
	for _, p := range []struct {
		t    tier
		days int
	}{{sensor5m, days}, {sensor1h, max(days, hourTierDays)}, {sensor1d, max(days, dayTierDays)}} {
		cutoff := now().Add(-time.Duration(p.days) * 24 * time.Hour).UnixMilli()
		q := sensorPruneSQL(p.t)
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

func sensorPruneSQL(t tier) string {
	return fmt.Sprintf(`DELETE FROM %[1]s WHERE (device_id, sensor, ts) IN
		(SELECT device_id, sensor, ts FROM %[1]s WHERE device_id IN (SELECT id FROM devices)
		AND sensor IN (SELECT id FROM sensor_names) AND ts < ? LIMIT 5000)`, t.table)
}

// sensorTier: the sensor table a chart range reads (the same steps as Ranges).
func sensorTier(t tier) tier {
	if t == tier5m {
		return sensor5m
	}
	return sensor1h
}

func (s *Store) sensorPoints(ctx context.Context, deviceID int64, sensor, rng string) ([]Point, error) {
	out := []Point{}
	r, ok := Ranges[rng]
	if !ok {
		return out, nil
	}
	t := sensorTier(r.tier)
	since := bucket(now().Add(-r.Span), t.step)
	rows, err := s.DB.QueryContext(ctx, "SELECT ts, sum / n, min, max FROM "+t.table+
		" WHERE device_id = ? AND sensor = (SELECT id FROM sensor_names WHERE name = ?) AND ts >= ? ORDER BY ts", deviceID, sensor, since)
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

// availableSensors: the sensors the device has history of, by name; not the
// flash memory and the pools, which have charts of their own (statehistory.go).
func (s *Store) availableSensors(ctx context.Context, deviceID int64) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT name FROM sensor_names WHERE name NOT LIKE 'flash.%' AND name NOT LIKE 'pool.%' AND id IN
		(SELECT sensor FROM sensor_5m WHERE device_id = ? UNION SELECT sensor FROM sensor_1h WHERE device_id = ?) ORDER BY name`, deviceID, deviceID)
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
		out = append(out, SensorPrefix+n)
	}
	return out, rows.Err()
}
