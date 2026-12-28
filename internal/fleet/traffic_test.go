package fleet

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"
)

func u64(v uint64) *uint64 { return &v }

// trafficPoll: one poll's bytes since the previous one, over secs.
func trafficPoll(t *testing.T, s *Store, id int64, when string, ifaces ...IfaceSnap) {
	t.Helper()
	at(t, when)
	if !record(t, s, id, Snapshot{Status: "online", CPU: f64(1), Interfaces: ifaces}) {
		t.Fatal("poll not recorded")
	}
}

func moved(name string, rx, tx uint64, secs float64) IfaceSnap {
	return IfaceSnap{Name: name, Type: "ether", Running: true, RxBytes: u64(rx), TxBytes: u64(tx), Secs: secs}
}

// SPEC M3.5: each running interface's bytes are kept per minute and rolled
// up exactly to 5 minutes, hours and days, with the highest minute rate
// above the minute tier; an interface without counters is not history.
func TestTrafficHistory(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "r1", nil)
	// 10:00 two polls of 30 s in the same minute; 10:01 one minute; 10:07 a fast minute
	down := moved("ether3", 0, 0, 30)
	down.Running = false
	idle := moved("ether4", 0, 0, 30)
	trafficPoll(t, s, id, "2026-09-01 10:00:10", moved("ether1", 750_000, 75_000, 30), IfaceSnap{Name: "ether2", Running: true}, down, idle)
	trafficPoll(t, s, id, "2026-09-01 10:00:40", moved("ether1", 750_000, 75_000, 30))
	trafficPoll(t, s, id, "2026-09-01 10:01:40", moved("ether1", 1_500_000, 150_000, 60))
	trafficPoll(t, s, id, "2026-09-01 10:07:40", moved("ether1", 7_500_000, 750_000, 60))
	if n := count(t, s, "SELECT COUNT(*) FROM traffic_1m"); n != 4 {
		t.Fatalf("%d minute rows, want 4: ether1 three, ether4 (running, idle) one; ether2 has no counters, ether3 is down and empty", n)
	}
	var rx, tx, ms int64
	s.DB.QueryRow("SELECT rx, tx, ms FROM traffic_1m WHERE device_id=? AND ts=?", id, msAt(t, "2026-09-01 10:00:00")).Scan(&rx, &tx, &ms)
	if rx != 1_500_000 || tx != 150_000 || ms != 60_000 {
		t.Fatalf("minute 10:00: rx %d tx %d ms %d", rx, tx, ms)
	}

	at(t, "2026-09-01 10:30:00")
	pts, err := s.TrafficPoints(ctx, id, "ether1", "1h")
	if err != nil {
		t.Fatal(err)
	}
	// 1.5 MB in 60 s = 200 kbit/s
	if len(pts) != 3 || pts[0].Rx != 200_000 || pts[0].Tx != 20_000 || pts[2].Rx != 1_000_000 || pts[0].RxPeak != nil {
		t.Fatalf("1h points %+v", pts)
	}
	for i := 0; i < 2; i++ { // idempotent
		if err := s.RollupMetrics(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var peak float64
	s.DB.QueryRow("SELECT rx, ms, rx_peak FROM traffic_5m WHERE device_id=? AND ts=?", id, msAt(t, "2026-09-01 10:00:00")).Scan(&rx, &ms, &peak)
	if rx != 3_000_000 || ms != 120_000 || peak != 200_000 {
		t.Fatalf("5 minutes 10:00: rx %d ms %d peak %v", rx, ms, peak)
	}
	s.DB.QueryRow("SELECT rx, ms, rx_peak FROM traffic_1h WHERE device_id=?", id).Scan(&rx, &ms, &peak)
	if rx != 10_500_000 || ms != 180_000 || peak != 1_000_000 {
		t.Fatalf("hour: rx %d ms %d peak %v", rx, ms, peak)
	}
	s.DB.QueryRow("SELECT rx, ms, rx_peak FROM traffic_1d WHERE device_id=?", id).Scan(&rx, &ms, &peak)
	if rx != 10_500_000 || ms != 180_000 || peak != 1_000_000 {
		t.Fatalf("day: rx %d ms %d peak %v", rx, ms, peak)
	}
	pts, _ = s.TrafficPoints(ctx, id, "ether1", "24h")
	if len(pts) != 2 || pts[0].Rx != 200_000 || pts[0].RxPeak == nil || *pts[0].RxPeak != 200_000 {
		t.Fatalf("24h points (5 minutes) %+v", pts)
	}
	pts, _ = s.TrafficPoints(ctx, id, "ether1", "7d")
	if len(pts) != 1 || math.Abs(pts[0].Rx-10_500_000*8.0/180) > 1e-6 || *pts[0].RxPeak != 1_000_000 {
		t.Fatalf("7d points (hours) %+v", pts)
	}
	if list, _ := s.TrafficInterfaces(ctx, id); len(list) != 2 || list[0] != "ether1" || list[1] != "ether4" {
		t.Fatalf("interfaces %v", list)
	}
	for _, bad := range []string{"", "a\x00b", strings.Repeat("x", 65)} {
		if ValidIfaceName(bad) {
			t.Errorf("%q taken for an interface name", bad)
		}
	}
	if pts, _ := s.TrafficPoints(ctx, id, "ether9", "1h"); len(pts) != 0 {
		t.Fatal("points for an interface without history")
	}

	// minutes 7 days, 5 minutes TrafficDays, hours a year
	s.TrafficDays = func() int { return 10 }
	at(t, "2026-09-09 00:00:00")
	if err := s.PruneMetrics(ctx, 90); err != nil {
		t.Fatal(err)
	}
	if count(t, s, "SELECT COUNT(*) FROM traffic_1m") != 0 || count(t, s, "SELECT COUNT(*) FROM traffic_5m") == 0 {
		t.Fatal("after 8 days: the minutes should be gone, the 5 minutes kept")
	}
	at(t, "2026-09-12 00:00:00")
	s.PruneMetrics(ctx, 90)
	if count(t, s, "SELECT COUNT(*) FROM traffic_5m") != 0 || count(t, s, "SELECT COUNT(*) FROM traffic_1h") == 0 {
		t.Fatal("after 11 days with TrafficDays 10: the 5 minutes should be gone, the hours kept")
	}
	if err := s.DeleteDevice(ctx, id); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"traffic_1m", "traffic_5m", "traffic_1h", "traffic_1d"} {
		if c := count(t, s, "SELECT COUNT(*) FROM "+tbl); c != 0 {
			t.Errorf("%s keeps %d rows of a deleted device", tbl, c)
		}
	}
}

func TestTrafficQueriesUseThePrimaryKey(t *testing.T) {
	s := testStore(t)
	queries := []string{trafficPruneSQL(traffic1m), trafficPruneSQL(traffic5m), trafficPruneSQL(traffic1h), trafficPruneSQL(traffic1d),
		"SELECT ts, rx * 8000.0 / ms FROM traffic_1m WHERE device_id = ? AND iface = (SELECT id FROM iface_names WHERE name = ?) AND ts >= ? AND ms > 0 ORDER BY ts",
		"DELETE FROM traffic_1m WHERE device_id = ?1 AND (iface, ts) IN (SELECT iface, ts FROM traffic_1m WHERE device_id = ?1 ORDER BY iface, ts LIMIT ?2)"}
	for _, r := range trafficRollups {
		queries = append(queries, r.sql)
	}
	for _, q := range queries {
		var args []any
		for i := strings.Count(q, "?"); i > 0; i-- {
			args = append(args, 1)
		}
		if strings.Contains(q, "?2") {
			args = []any{1, 1}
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
		if strings.Contains(joined, "SCAN traffic_") || !strings.Contains(joined, "USING PRIMARY KEY") {
			t.Errorf("full scan of a traffic tier:\n%s\nplan: %s", q, joined)
		}
		// a time range is sought per interface, not read from a device's whole history
		if strings.Contains(q, "ts >= ?") || strings.Contains(q, "ts < ? LIMIT") {
			if !strings.Contains(joined, "iface=? AND ts") {
				t.Errorf("the time range is not part of the key search:\n%s\nplan: %s", q, joined)
			}
		}
	}
}

// SPEC M4.8: an interface's bytes since the start of the month, from the
// hour tier where rolled up and the minute tier after it; the month before
// does not count.
func TestTrafficSinceMonthStart(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "r1", nil)
	lte := func(rx, tx uint64) IfaceSnap { m := moved("lte1", rx, tx, 60); m.Type = "lte"; return m }
	trafficPoll(t, s, id, "2026-08-31 23:50:10", lte(5_000, 500)) // last month
	trafficPoll(t, s, id, "2026-09-01 00:10:10", lte(1_000, 100))
	trafficPoll(t, s, id, "2026-09-01 10:00:10", lte(2_000, 200))
	at(t, "2026-09-01 12:00:30")
	if err := s.RollupMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	trafficPoll(t, s, id, "2026-09-01 12:30:10", lte(4_000, 400)) // after the rollup: minute tier only
	from := MonthStart(time.Date(2026, 9, 17, 8, 0, 0, 0, time.UTC))
	if from.Format(time.DateTime) != "2026-09-01 00:00:00" {
		t.Fatal(from)
	}
	rx, tx, err := s.TrafficSince(ctx, id, "lte1", from)
	if err != nil || rx != 7_000 || tx != 700 {
		t.Fatalf("rx %d tx %d %v", rx, tx, err)
	}
	if rx, _, _ := s.TrafficSince(ctx, id, "ether9", from); rx != 0 {
		t.Fatal("an interface without history")
	}
}
