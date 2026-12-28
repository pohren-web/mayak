package fleet

import (
	"context"
	"strings"
	"testing"
	"time"
)

// at moves the history clock for the rest of the test.
func at(t *testing.T, ts string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.DateTime, ts)
	if err != nil {
		t.Fatal(err)
	}
	now = func() time.Time { return tm }
	t.Cleanup(func() { now = time.Now })
	return tm
}

func f64(v float64) *float64 { return &v }

func poll(t *testing.T, s *Store, id int64, when string, cpu, temp *float64) {
	t.Helper()
	at(t, when)
	if !record(t, s, id, Snapshot{Status: "online", CPU: cpu, Temperature: temp, Memory: f64(40)}) {
		t.Fatal("poll not recorded")
	}
}

func count(t *testing.T, s *Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.DB.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// ADR-0003 / REVIEW PERF-1: every poll lands in one row per 5 minutes.
func TestPollsShareAFiveMinuteRow(t *testing.T) {
	s := testStore(t)
	id := addDevice(t, s, "r1", nil)
	poll(t, s, id, "2026-09-01 10:00:10", f64(10), f64(50))
	poll(t, s, id, "2026-09-01 10:01:10", f64(30), nil) // no temperature this time
	poll(t, s, id, "2026-09-01 10:04:59", f64(20), f64(54))
	poll(t, s, id, "2026-09-01 10:05:00", f64(90), nil)
	if n := count(t, s, "SELECT COUNT(*) FROM metrics_5m WHERE device_id=?", id); n != 2 {
		t.Fatalf("%d rows for 4 polls in two 5-minute buckets, want 2", n)
	}
	var cpuSum, cpuMin, cpuMax, tSum float64
	var cpuN, tN, vN int
	s.DB.QueryRow(`SELECT cpu_sum, cpu_n, cpu_min, cpu_max, temperature_sum, temperature_n, voltage_n FROM metrics_5m
		WHERE device_id=? ORDER BY ts LIMIT 1`, id).Scan(&cpuSum, &cpuN, &cpuMin, &cpuMax, &tSum, &tN, &vN)
	if cpuSum != 60 || cpuN != 3 || cpuMin != 10 || cpuMax != 30 || tSum != 104 || tN != 2 || vN != 0 {
		t.Fatalf("first bucket: cpu %v/%d [%v..%v], temperature %v/%d, voltage n %d", cpuSum, cpuN, cpuMin, cpuMax, tSum, tN, vN)
	}

	at(t, "2026-09-01 11:00:00")
	pts, err := s.Points(context.Background(), id, "cpu", "1h")
	if err != nil {
		t.Fatal(err)
	}
	if len(pts) != 2 || pts[0].Ts != "2026-09-01 10:00:00" || pts[0].Value != 20 || *pts[0].Min != 10 || *pts[0].Max != 30 || pts[1].Value != 90 {
		t.Fatalf("points %+v", pts)
	}
	if av, _ := s.AvailableMetrics(context.Background(), id); len(av) != 3 || av[0] != "cpu" || av[1] != "memory" || av[2] != "temperature" {
		t.Fatalf("available %v", av)
	}
}

// Rollups are exact (sums and counts, not averages of averages) and can run
// any number of times; a later run completes the partial hour.
func TestRollupIsExactAndIdempotent(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "r1", nil)
	poll(t, s, id, "2026-09-01 10:00:00", f64(10), nil)
	poll(t, s, id, "2026-09-01 10:01:00", f64(20), nil) // bucket 10:00 avg 15 (2 samples)
	poll(t, s, id, "2026-09-01 10:55:00", f64(60), nil) // bucket 10:55 avg 60 (1 sample)
	poll(t, s, id, "2026-09-01 11:10:00", f64(5), nil)
	if err := s.RollupMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.RollupMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	var sum float64
	var n int
	s.DB.QueryRow("SELECT cpu_sum, cpu_n FROM metrics_1h WHERE device_id=? AND ts=?", id, at(t, "2026-09-01 10:00:00").UnixMilli()).Scan(&sum, &n)
	if sum != 90 || n != 3 {
		t.Fatalf("hour 10: sum %v n %d, want 90 / 3 (avg 30, not the average of averages 37.5)", sum, n)
	}
	poll(t, s, id, "2026-09-01 11:20:00", f64(15), nil) // the partial hour 11 grows
	if err := s.RollupMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	s.DB.QueryRow("SELECT cpu_sum, cpu_n FROM metrics_1h WHERE device_id=? AND ts=?", id, at(t, "2026-09-01 11:00:00").UnixMilli()).Scan(&sum, &n)
	if sum != 20 || n != 2 {
		t.Fatalf("hour 11 after a second rollup: sum %v n %d, want 20 / 2", sum, n)
	}
	if h := count(t, s, "SELECT COUNT(*) FROM metrics_1h"); h != 2 {
		t.Fatalf("%d hour rows, want 2", h)
	}
	s.DB.QueryRow("SELECT cpu_sum, cpu_n FROM metrics_1d WHERE device_id=?", id).Scan(&sum, &n)
	if sum != 110 || n != 5 {
		t.Fatalf("day: sum %v n %d, want 110 / 5", sum, n)
	}

	// a week is read from the hour rows
	at(t, "2026-09-02 09:00:00")
	pts, err := s.Points(ctx, id, "cpu", "7d")
	if err != nil {
		t.Fatal(err)
	}
	if len(pts) != 2 || pts[0].Value != 30 || pts[1].Value != 10 || Step("7d") != time.Hour {
		t.Fatalf("7d points %+v", pts)
	}
	if pts, _ := s.Points(ctx, id, "nope", "7d"); len(pts) != 0 {
		t.Fatal("unknown metric returned points")
	}
}

// Each tier keeps its own retention; deleting a device removes its history.
func TestPruneByTierAndCascade(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "r1", nil)
	poll(t, s, id, "2026-01-01 10:00:00", f64(10), nil) // old
	poll(t, s, id, "2026-09-01 10:00:00", f64(20), nil) // recent
	if err := s.RollupMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	at(t, "2026-09-02 00:00:00")
	if err := s.PruneMetrics(ctx, 90); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, "SELECT COUNT(*) FROM metrics_5m"); n != 1 {
		t.Fatalf("5-minute rows after pruning at 90 days: %d, want 1", n)
	}
	if n := count(t, s, "SELECT COUNT(*) FROM metrics_1h"); n != 2 {
		t.Fatalf("hour rows (kept a year): %d, want 2", n)
	}
	if err := s.DeleteDevice(ctx, id); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"metrics_5m", "metrics_1h", "metrics_1d"} {
		if n := count(t, s, "SELECT COUNT(*) FROM "+tbl); n != 0 {
			t.Errorf("%s keeps %d rows of a deleted device", tbl, n)
		}
	}
}

// The tiers have no index on ts (ADR-0003, size): every history query must
// walk the primary key, never scan a whole tier.
func TestHistoryQueriesUseThePrimaryKey(t *testing.T) {
	s := testStore(t)
	queries := []string{rollupHourSQL, rollupDaySQL, pruneSQL(tier5m), pruneSQL(tier1h), pruneSQL(tier1d),
		"SELECT ts, cpu_sum / cpu_n FROM metrics_5m WHERE device_id = ? AND ts >= ? AND cpu_n > 0 ORDER BY ts"}
	for _, q := range queries {
		rows, err := s.DB.Query("EXPLAIN QUERY PLAN "+q, 1, 2)
		if err != nil {
			rows, err = s.DB.Query("EXPLAIN QUERY PLAN "+q, 1)
		}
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
		if strings.Contains(joined, "SCAN metrics_") || !strings.Contains(joined, "USING PRIMARY KEY") {
			t.Errorf("full scan of a metric tier:\n%s\nplan: %s", q, joined)
		}
	}
}
