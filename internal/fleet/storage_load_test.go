//go:build load

package fleet

// Storage and write budget of the metric history (ADR-0003, REVIEW PERF-1 /
// PERF-5) for 1,000 devices polled every 60 s. Fills one day of 5-minute
// rows, rolls it up, measures the database, and extrapolates to the
// retention of every tier (5 min: 90 days, hour: 1 year, day: 5 years).
// Built only with the `load` tag:
//
//	go test -tags load -count=1 -run StorageBudget -v ./internal/fleet

import (
	"context"
	"fmt"
	"testing"
	"time"

	"mayak/internal/auth"
)

func dbSize(t *testing.T, s *Store) int64 {
	t.Helper()
	if _, err := s.DB.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	var pages, size int64
	s.DB.QueryRow("PRAGMA page_count").Scan(&pages)
	s.DB.QueryRow("PRAGMA page_size").Scan(&size)
	return pages * size
}

func TestStorageBudget(t *testing.T) {
	const devices = 1000
	s, ctx := testStore(t), context.Background()

	tx, _ := s.DB.Begin()
	for i := 1; i <= devices; i++ {
		if _, err := tx.Exec("INSERT INTO devices (name, host) VALUES (?, ?)", fmt.Sprintf("load-%d", i), fmt.Sprintf("10.0.%d.%d", i/256, i%256)); err != nil {
			t.Fatal(err)
		}
	}
	tx.Commit()

	// the write path: one RecordPoll per device and minute, as the poller does it
	ifaces := make([]IfaceSnap, 10)
	for i := range ifaces {
		ifaces[i] = IfaceSnap{Name: fmt.Sprintf("ether%d", i+1), Type: "ether", Running: i%2 == 0}
	}
	ts, _ := s.PollTargets(ctx)
	began := time.Now()
	for _, tg := range ts {
		snap := Snapshot{Status: "online", CPU: f64(12), Memory: f64(40), Temperature: f64(51), Voltage: f64(24), Interfaces: ifaces}
		if _, err := s.RecordPoll(ctx, tg, snap); err != nil {
			t.Fatal(err)
		}
	}
	perPoll := time.Since(began) / devices
	t.Logf("RecordPoll: %v per device poll (with 10 interfaces) -> %.1f %% of one core at %d devices / 60 s",
		perPoll, 100*perPoll.Seconds()*devices/60, devices)

	// one day of 5-minute rows (5 samples each), as a day of polling leaves them
	before := dbSize(t, s)
	day := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	tx, _ = s.DB.Begin()
	stmt, _ := tx.Prepare(`INSERT OR REPLACE INTO metrics_5m (device_id, ts, cpu_sum, cpu_n, cpu_min, cpu_max, memory_sum, memory_n, memory_min, memory_max,
		temperature_sum, temperature_n, temperature_min, temperature_max, voltage_sum, voltage_n, voltage_min, voltage_max)
		VALUES (?, ?, 60, 5, 3, 25, 200, 5, 39, 41, 255, 5, 50, 52, 120, 5, 23.9, 24.1)`)
	for b := 0; b < 288; b++ {
		for _, tg := range ts {
			if _, err := stmt.Exec(tg.ID, day.Add(time.Duration(b)*5*time.Minute).UnixMilli()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	five := dbSize(t, s) - before
	var pages, payload, unused int64
	if err := s.DB.QueryRow("SELECT COUNT(*), SUM(payload), SUM(unused) FROM dbstat WHERE name = 'metrics_5m'").Scan(&pages, &payload, &unused); err == nil {
		rows := float64(288 * devices)
		t.Logf("5-minute row: %.0f B on disk (%.0f B data, %.0f B free space in pages)", float64(five)/rows, float64(payload)/rows, float64(unused)/rows)
	}

	now = func() time.Time { return day.Add(24 * time.Hour) }
	defer func() { now = time.Now }()
	began = time.Now()
	if err := s.RollupMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("rollup of one day for %d devices: %v", devices, time.Since(began))
	rolled := dbSize(t, s) - before - five

	mb := func(b float64) float64 { return b / (1 << 20) }
	hour, dayRows := float64(rolled)*24/25, float64(rolled)/25 // hour and day rows are 24:1
	growth90 := 90 * (float64(five) + hour + dayRows)
	full := 90*float64(five) + 365*hour + 5*365*dayRows
	t.Logf("per day for %d devices: 5-minute rows %.1f MB, hour and day rows %.2f MB", devices, mb(float64(five)), mb(float64(rolled)))
	t.Logf("growth in 90 days: %.0f MB; at full retention (5 min 90 d, hour 1 y, day 5 y): %.0f MB", mb(growth90), mb(full))
	// ADR-0003 budget, set from this measurement: 2.5 GB per 1,000 devices in 90 days
	if growth90 > 2.5*(1<<30) {
		t.Fatalf("metric history grows %.0f MB in 90 days > 2.5 GB budget (ADR-0003)", mb(growth90))
	}
}

// SPEC M3.5: the sensor tiers beside metrics_*. Six sensors a device (a
// CCR2004 has eight rows of /system health, five of them numbers; a CRS326
// one): one day of 5-minute rows and its rollup, grown to 90 days.
func TestSensorStorageBudget(t *testing.T) {
	const devices, sensors = 1000, 6
	s, ctx := testStore(t), context.Background()
	tx, _ := s.DB.Begin()
	for i := 1; i <= devices; i++ {
		if _, err := tx.Exec("INSERT INTO devices (name, host) VALUES (?, ?)", fmt.Sprintf("load-%d", i), fmt.Sprintf("10.0.%d.%d", i/256, i%256)); err != nil {
			t.Fatal(err)
		}
	}
	tx.Commit()
	names := []string{"cpu-temperature", "board-temperature1", "board-temperature2", "fan1-speed", "fan2-speed", "psu1-voltage"}
	before := dbSize(t, s)
	day := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	tx, _ = s.DB.Begin()
	for _, n := range names[:sensors] {
		tx.Exec("INSERT INTO sensor_names (name) VALUES (?)", n)
	}
	stmt, _ := tx.Prepare(`INSERT OR REPLACE INTO sensor_5m (device_id, sensor, ts, sum, n, min, max) VALUES (?, ?, ?, 15000, 5, 2950, 3050)`)
	for b := 0; b < 288; b++ {
		for d := 1; d <= devices; d++ {
			for i := range names[:sensors] {
				if _, err := stmt.Exec(d, i+1, day.Add(time.Duration(b)*5*time.Minute).UnixMilli()); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	five := dbSize(t, s) - before
	now = func() time.Time { return day.Add(24 * time.Hour) }
	defer func() { now = time.Now }()
	began := time.Now()
	if err := s.RollupMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("rollup of one day of sensors for %d devices: %v", devices, time.Since(began))
	rolled := dbSize(t, s) - before - five
	mb := func(b float64) float64 { return b / (1 << 20) }
	rows := float64(288 * devices * sensors)
	t.Logf("5-minute sensor row: %.0f B on disk", float64(five)/rows)
	hour, dayRows := float64(rolled)*24/25, float64(rolled)/25
	growth90 := 90 * (float64(five) + hour + dayRows)
	t.Logf("per day for %d devices x %d sensors: 5-minute rows %.1f MB, hour and day rows %.2f MB; growth in 90 days: %.0f MB",
		devices, sensors, mb(float64(five)), mb(float64(rolled)), mb(growth90))
	// budget set from this measurement (ADR-0003, sensor tiers; 2026-12-16:
	// 29 B a row, 4.7 GB): 5 GB per 1,000 devices with six sensors each in
	// 90 days. With the name in every row it was 46 B and 7.4 GB.
	if growth90 > 5*(1<<30) {
		t.Fatalf("sensor history grows %.0f MB in 90 days > 5 GB budget", mb(growth90))
	}
}

// SPEC M3.5, the traffic tiers (owner's choice 2026-12-16: minutes 7 days,
// 5 minutes 30, hours a year, days 5 years). 200 devices x 20 running
// interfaces, one poll a minute, measured for a day of minutes and scaled;
// also the cost of the write in RecordPoll.
func TestTrafficStorageBudget(t *testing.T) {
	const devices, ifaces = 200, 20
	s, ctx := testStore(t), context.Background()
	tx, _ := s.DB.Begin()
	for i := 1; i <= devices; i++ {
		tx.Exec("INSERT INTO devices (name, host) VALUES (?, ?)", fmt.Sprintf("load-%d", i), fmt.Sprintf("10.0.%d.%d", i/256, i%256))
	}
	for i := 1; i <= ifaces; i++ {
		tx.Exec("INSERT INTO iface_names (name) VALUES (?)", fmt.Sprintf("ether%d", i))
	}
	tx.Commit()

	// the write path: RecordPoll with 20 interfaces that moved bytes
	list := make([]IfaceSnap, ifaces)
	for i := range list {
		rx, txb := uint64(1_000_000+i*7919), uint64(200_000+i*104729)
		list[i] = IfaceSnap{Name: fmt.Sprintf("ether%d", i+1), Type: "ether", Running: true, RxBytes: &rx, TxBytes: &txb, Secs: 60.2}
	}
	ts, _ := s.PollTargets(ctx)
	began := time.Now()
	for _, tg := range ts {
		if _, err := s.RecordPoll(ctx, tg, Snapshot{Status: "online", CPU: f64(12), Interfaces: list}); err != nil {
			t.Fatal(err)
		}
	}
	perPoll := time.Since(began) / devices
	t.Logf("RecordPoll with 20 interfaces of traffic: %v per poll -> %.1f %% of one core at 1000 devices / 60 s", perPoll, 100*perPoll.Seconds()*1000/60)

	before := dbSize(t, s)
	day := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	tx, _ = s.DB.Begin()
	stmt, _ := tx.Prepare("INSERT OR REPLACE INTO traffic_1m (device_id, iface, ts, rx, tx, ms) VALUES (?, ?, ?, ?, ?, ?)")
	for m := 0; m < 1440; m++ {
		for d := 1; d <= devices; d++ {
			for i := 1; i <= ifaces; i++ {
				if _, err := stmt.Exec(d, i, day.Add(time.Duration(m)*time.Minute).UnixMilli(), 1_234_567+m*d, 234_567+i*m, 60_000+(m*d)%900); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	minutes := dbSize(t, s) - before
	now = func() time.Time { return day.Add(24 * time.Hour) }
	defer func() { now = time.Now }()
	began = time.Now()
	if err := s.RollupMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("rollup of one day of traffic for %d devices x %d interfaces: %v", devices, ifaces, time.Since(began))
	var five, hour, dayB float64
	for _, x := range []struct {
		table string
		into  *float64
	}{{"traffic_5m", &five}, {"traffic_1h", &hour}, {"traffic_1d", &dayB}} {
		var pages int64
		s.DB.QueryRow("SELECT COUNT(*) FROM dbstat WHERE name = ?", x.table).Scan(&pages)
		*x.into = float64(pages * 4096)
	}
	n := float64(devices * ifaces)
	perIface := func(b float64) float64 { return b / n }
	t.Logf("per interface and day: minutes %.0f KB, 5 minutes %.0f KB, hours %.1f KB", perIface(float64(minutes))/1024, perIface(five)/1024, perIface(hour)/1024)
	held := 7*perIface(float64(minutes)) + DefaultTrafficDays*perIface(five) + 365*perIface(hour) + 5*365*perIface(dayB)
	t.Logf("held at full retention: %.2f MB per interface; 1000 devices x 20: %.1f GB; 25 routers x 12: %.0f MB",
		held/(1<<20), held*20000/(1<<30), held*300/(1<<20))
	// budget set from this measurement (ADR-0003, traffic tiers)
	if held > 1.5*(1<<20) {
		t.Fatalf("traffic history holds %.2f MB per interface > 1.5 MB budget", held/(1<<20))
	}
}

// The history gaps report (SPEC M3.5) over 30 days of 1,000 devices, each
// with a hole now and then: read device by device through the key, only
// the holes kept.
func TestHistoryGapsAtScale(t *testing.T) {
	const devices, days = 1000, 30
	s, ctx := testStore(t), context.Background()
	end := time.Date(2026, 9, 30, 0, 0, 0, 0, time.UTC)
	start := end.Add(-days * 24 * time.Hour)
	tx, _ := s.DB.Begin()
	for i := 1; i <= devices; i++ {
		tx.Exec("INSERT INTO devices (name, host, created_at) VALUES (?, ?, ?)", fmt.Sprintf("load-%d", i), fmt.Sprintf("10.0.%d.%d", i/256, i%256), start.Add(-time.Hour).UnixMilli())
	}
	stmt, _ := tx.Prepare("INSERT INTO metrics_5m (device_id, ts) VALUES (?, ?)")
	for d := 1; d <= devices; d++ {
		for b, k := start.UnixMilli(), 0; b < end.UnixMilli(); b, k = b+300_000, k+1 {
			if (k+d*37)%997 < 4 { // a 20-minute hole about every 3.5 days
				continue
			}
			stmt.Exec(d, b)
		}
	}
	tx.Commit()
	now = func() time.Time { return end.Add(10 * time.Minute) }
	t.Cleanup(func() { now = time.Now })
	admin := &auth.User{ID: 1, Role: "admin", AllSites: true}
	began := time.Now()
	r, err := s.HistoryGaps(ctx, admin, "30d", 15)
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(began)
	n := 0
	for _, d := range r.Devices {
		n += len(d.Gaps)
	}
	t.Logf("30 days of %d devices: %v, %d devices with %d gaps", devices, took, len(r.Devices), n)
	if r.Checked != devices || n < devices*5 {
		t.Fatalf("%d checked, %d gaps", r.Checked, n)
	}
	if took > 30*time.Second {
		t.Fatalf("report took %v, budget 30 s", took)
	}
}
