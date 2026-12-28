package fleet

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func sensorPoll(t *testing.T, s *Store, id int64, when string, health ...HealthSensor) {
	t.Helper()
	at(t, when)
	if !record(t, s, id, Snapshot{Status: "online", CPU: f64(1), Health: health}) {
		t.Fatal("poll not recorded")
	}
}

// msAt: a bucket's epoch ms, without moving the history clock.
func msAt(t *testing.T, ts string) int64 {
	t.Helper()
	tm, err := time.Parse(time.DateTime, ts)
	if err != nil {
		t.Fatal(err)
	}
	return tm.UnixMilli()
}

func hs(name, value, typ string) HealthSensor {
	return HealthSensor{Name: name, Value: value, Type: typ}
}

// SPEC M3.5: every numeric sensor gets its own history in the tiers of
// ADR-0003; states are not history; rollups are exact; a sensor's history is
// asked for as "sensor:<name>" and listed with the device's metrics.
func TestSensorHistory(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "r1", nil)
	sensorPoll(t, s, id, "2026-09-01 10:00:00", hs("fan1-speed", "3000", "RPM"), hs("psu1-state", "ok", ""), hs("board-temperature1", "40", "C"))
	sensorPoll(t, s, id, "2026-09-01 10:01:00", hs("fan1-speed", "3100", "RPM"), hs("psu1-state", "fail", ""), hs("board-temperature1", "x", "C"))
	sensorPoll(t, s, id, "2026-09-01 10:50:00", hs("fan1-speed", "2900", "RPM"))
	sensorPoll(t, s, id, "2026-09-01 11:05:00", hs("fan1-speed", "5000", "RPM"))
	if n := count(t, s, "SELECT COUNT(*) FROM sensor_5m WHERE sensor=(SELECT id FROM sensor_names WHERE name='psu1-state')"); n != 0 {
		t.Fatalf("a state was kept as history: %d rows", n)
	}
	var sum, lo, hi float64
	var n int
	s.DB.QueryRow("SELECT sum, n, min, max FROM sensor_5m WHERE device_id=? AND sensor=(SELECT id FROM sensor_names WHERE name='fan1-speed') AND ts=?", id, msAt(t, "2026-09-01 10:00:00")).Scan(&sum, &n, &lo, &hi)
	if sum != 6100 || n != 2 || lo != 3000 || hi != 3100 {
		t.Fatalf("5-minute row: sum %v n %d min %v max %v", sum, n, lo, hi)
	}
	if c := count(t, s, "SELECT n FROM sensor_5m WHERE sensor=(SELECT id FROM sensor_names WHERE name='board-temperature1')"); c != 1 {
		t.Fatalf("a value that is no number was counted: n %d", c)
	}
	for i := 0; i < 2; i++ { // idempotent
		if err := s.RollupMetrics(ctx); err != nil {
			t.Fatal(err)
		}
	}
	s.DB.QueryRow("SELECT sum, n, min, max FROM sensor_1h WHERE device_id=? AND sensor=(SELECT id FROM sensor_names WHERE name='fan1-speed') AND ts=?", id, msAt(t, "2026-09-01 10:00:00")).Scan(&sum, &n, &lo, &hi)
	if sum != 9000 || n != 3 || lo != 2900 || hi != 3100 {
		t.Fatalf("hour row: sum %v n %d min %v max %v", sum, n, lo, hi)
	}
	s.DB.QueryRow("SELECT sum, n FROM sensor_1d WHERE device_id=? AND sensor=(SELECT id FROM sensor_names WHERE name='fan1-speed')", id).Scan(&sum, &n)
	if sum != 14000 || n != 4 {
		t.Fatalf("day row: sum %v n %d", sum, n)
	}

	at(t, "2026-09-01 11:30:00")
	pts, err := s.Points(ctx, id, "sensor:fan1-speed", "24h")
	if err != nil {
		t.Fatal(err)
	}
	if len(pts) != 3 || pts[0].Value != 3050 || *pts[0].Min != 3000 || pts[2].Value != 5000 {
		t.Fatalf("24h points %+v", pts)
	}
	at(t, "2026-09-02 09:00:00")
	if pts, _ := s.Points(ctx, id, "sensor:fan1-speed", "7d"); len(pts) != 2 || pts[0].Value != 3000 {
		t.Fatalf("7d points (hours) %+v", pts)
	}
	for _, bad := range []string{"sensor:", "sensor:Fan", "sensor:fan1-speed;--", "sensorfan1-speed"} {
		if SensorName(bad) != "" {
			t.Errorf("%q taken for a sensor", bad)
		}
	}
	list, err := s.AvailableMetrics(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(list); got != "[cpu memory sensor:board-temperature1 sensor:fan1-speed]" && got != "[cpu sensor:board-temperature1 sensor:fan1-speed]" {
		t.Fatalf("available: %v", list)
	}

	// retention as the metric tiers; a deleted device takes its history along
	at(t, "2027-01-01 00:00:00")
	if err := s.PruneMetrics(ctx, 90); err != nil {
		t.Fatal(err)
	}
	if c := count(t, s, "SELECT COUNT(*) FROM sensor_5m"); c != 0 {
		t.Fatalf("%d 5-minute sensor rows past 90 days", c)
	}
	if c := count(t, s, "SELECT COUNT(*) FROM sensor_1h"); c == 0 {
		t.Fatal("hour rows pruned before a year")
	}
	if err := s.DeleteDevice(ctx, id); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"sensor_5m", "sensor_1h", "sensor_1d"} {
		if c := count(t, s, "SELECT COUNT(*) FROM "+tbl); c != 0 {
			t.Errorf("%s keeps %d rows of a deleted device", tbl, c)
		}
	}
}

// As TestHistoryQueriesUseThePrimaryKey, for the sensor tiers.
func TestSensorQueriesUseThePrimaryKey(t *testing.T) {
	s := testStore(t)
	queries := []string{sensorRollupHourSQL, sensorRollupDaySQL, sensorPruneSQL(sensor5m), sensorPruneSQL(sensor1h), sensorPruneSQL(sensor1d),
		"SELECT ts, sum / n, min, max FROM sensor_5m WHERE device_id = ? AND sensor = (SELECT id FROM sensor_names WHERE name = ?) AND ts >= ? ORDER BY ts"}
	for _, q := range queries {
		var args []any
		for i := strings.Count(q, "?"); i > 0; i-- {
			args = append(args, 1)
		}
		rows, err := s.DB.Query("EXPLAIN QUERY PLAN "+q, args...)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, unused int
			var detail string
			rows.Scan(&id, &parent, &unused, &detail)
			plan = append(plan, detail)
		}
		rows.Close()
		joined := strings.Join(plan, "; ")
		if strings.Contains(joined, "SCAN sensor_") || !strings.Contains(joined, "USING PRIMARY KEY") {
			t.Errorf("full scan of a sensor tier:\n%s\nplan: %s", q, joined)
		}
		if strings.Contains(q, "ts >= ?") || strings.Contains(q, "ts < ? LIMIT") {
			if !strings.Contains(joined, "sensor=? AND ts") {
				t.Errorf("the time range is not part of the key search:\n%s\nplan: %s", q, joined)
			}
		}
	}
}
