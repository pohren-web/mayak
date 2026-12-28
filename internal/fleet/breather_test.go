package fleet

import (
	"testing"
	"time"
)

// A long round of short writes lets the others in (load check 2026-12-24):
// without the pauses polls ended with SQLITE_BUSY while 90 days of hours were
// summed up, or a shorter retention removed millions of rows.
func TestLongRoundsOfWritesPause(t *testing.T) {
	defer func(w, p time.Duration) { breatherWork, deleteBatchPause = w, p }(breatherWork, deleteBatchPause)
	breatherWork, deleteBatchPause = 0, 30*time.Millisecond
	s := testStore(t)
	ctx := t.Context()
	name, host := "gw", "198.18.0.1"
	id, err := s.CreateDevice(ctx, DeviceInput{Name: &name, Host: &host})
	if err != nil {
		t.Fatal(err)
	}
	// 40 days of 5-minute rows, summed up to ten hours ago
	if _, err := s.DB.ExecContext(ctx, `WITH RECURSIVE k(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM k WHERE n < 11520)
		INSERT INTO metrics_5m (device_id, ts, cpu_sum, cpu_n, cpu_min, cpu_max) SELECT ?, ? - n * 300000, 5, 1, 5, 5 FROM k`, id, bucket(now(), tier5m.step)); err != nil {
		t.Fatal(err)
	}
	hour := tier1h.step.Milliseconds()
	for _, table := range []string{"metrics_1h", "metrics_1d"} {
		if _, err := s.DB.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?, ?)", "metrics.rollup."+table, bucket(now(), tier1h.step)-10*hour); err != nil {
			t.Fatal(err)
		}
	}
	took := func(what string, atLeast time.Duration, f func() error) {
		t.Helper()
		t0 := time.Now()
		if err := f(); err != nil {
			t.Fatal(what, err)
		}
		if d := time.Since(t0); d < atLeast {
			t.Errorf("%s took %v: without a pause for the other writers (at least %v)", what, d, atLeast)
		}
	}
	took("ten hours to sum up", 10*deleteBatchPause, func() error { return s.RollupMetrics(ctx) })
	took("11,000 rows to remove", 2*deleteBatchPause, func() error { return s.PruneMetrics(ctx, 1) })

	// nothing to catch up with: the hourly round does not wait
	breatherWork, deleteBatchPause = 250*time.Millisecond, time.Hour
	if err := s.RollupMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneMetrics(ctx, 1); err != nil {
		t.Fatal(err)
	}
}
