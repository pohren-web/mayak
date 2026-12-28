package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestFreshDatabaseGetsLatestSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mayak.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	all, _ := migrations()
	if v, _ := userVersion(db); v != len(all) {
		t.Fatalf("user_version = %d, want %d", v, len(all))
	}
	for _, table := range []string{"users", "user_sites", "sites", "devices", "metrics_5m", "metrics_1h", "metrics_1d", "interfaces", "activity", "settings"} {
		if ok, _ := tableExists(db, table); !ok {
			t.Errorf("table %s missing", table)
		}
	}
}

// A database created by the Node v0.2.0 server (tables present, user_version
// 0) is adopted, its data kept, and it is reopened without changes.
func TestLegacyNodeDatabaseIsAdopted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mayak.db")
	legacy, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	schema, err := os.ReadFile(filepath.Join("testdata", "v0.2.0-schema.sql")) // the Node v0.2.0 schema, verbatim
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(string(schema)); err != nil {
		t.Fatal(err)
	}
	legacy.SetMaxOpenConns(1) // one connection: the PRAGMA below applies to every insert
	for _, q := range []string{
		"PRAGMA foreign_keys = OFF", // like the old files: rows of deleted devices may remain
		"INSERT INTO users (username, password_hash, role) VALUES ('old', 'x', 'viewer')",
		"INSERT INTO users (username, password_hash, role) VALUES ('scoped', 'x', 'viewer')",
		"INSERT INTO sites (name) VALUES ('HQ')",
		"INSERT INTO user_sites (user_id, site_id) SELECT id, 1 FROM users WHERE username='scoped'",
		"INSERT INTO devices (name, host) VALUES ('r1', '10.0.0.1')",
		// v0.2.0 metric samples: one row per metric per poll
		"INSERT INTO metrics (device_id, ts, metric, value) VALUES (1, '2026-09-01 10:01:00', 'cpu', 10)",
		"INSERT INTO metrics (device_id, ts, metric, value) VALUES (1, '2026-09-01 10:03:00', 'cpu', 30)",
		"INSERT INTO metrics (device_id, ts, metric, value) VALUES (1, '2026-09-01 10:03:00', 'memory', 50)",
		"INSERT INTO metrics (device_id, ts, metric, value) VALUES (1, '2026-09-01 10:07:00', 'cpu', 5)",
		"INSERT INTO metrics (device_id, ts, metric, value) VALUES (1, '2026-09-01 10:07:00', 'fan', 3000)",
		"INSERT INTO metrics (device_id, ts, metric, value) VALUES (99, '2026-09-01 10:01:00', 'cpu', 1)", // device deleted long ago
	} {
		if _, err := legacy.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	legacy.Close()

	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM users WHERE username='old'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("legacy row lost: n=%d err=%v", n, err)
	}
	all, _ := migrations()
	if v, _ := userVersion(db); v != len(all) {
		t.Fatalf("user_version = %d, want %d (adopted as 1, then migrated)", v, len(all))
	}
	// 0002: a user with site rows becomes scope 'sites', one without stays 'all'
	var oldMode, scopedMode string
	db.QueryRow("SELECT scope_mode FROM users WHERE username='old'").Scan(&oldMode)
	db.QueryRow("SELECT scope_mode FROM users WHERE username='scoped'").Scan(&scopedMode)
	if oldMode != "all" || scopedMode != "sites" {
		t.Fatalf("scope_mode old=%q scoped=%q", oldMode, scopedMode)
	}
	// 0006: the samples became 5-minute rows (sum, count, extremes per metric)
	type row struct {
		ts             int64
		cpuSum         float64
		cpuN, memN     int
		cpuMin, cpuMax float64
	}
	rows, err := db.Query("SELECT ts, cpu_sum, cpu_n, memory_n, cpu_min, cpu_max FROM metrics_5m ORDER BY device_id, ts")
	if err != nil {
		t.Fatal(err)
	}
	var got []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.ts, &r.cpuSum, &r.cpuN, &r.memN, &r.cpuMin, &r.cpuMax); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	rows.Close()
	at := func(s string) int64 { tm, _ := time.Parse(time.DateTime, s); return tm.UnixMilli() }
	want := []row{{at("2026-09-01 10:00:00"), 40, 2, 1, 10, 30}, {at("2026-09-01 10:05:00"), 5, 1, 0, 5, 5}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("metrics_5m = %+v, want %+v (the deleted device's sample dropped)", got, want)
	}
	if ok, _ := tableExists(db, "metrics"); ok {
		t.Error("the old metrics table is still there")
	}
	if backups, _ := filepath.Glob(path + ".pre-v*.bak"); len(backups) != 1 {
		t.Fatalf("want one backup before migrating the adopted database, got %v", backups)
	}
}

func TestNewerSchemaIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mayak.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("PRAGMA user_version = 999")
	db.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "newer") || !strings.Contains(err.Error(), "mayak restore FILE") {
		t.Fatalf("expected refusal, got %v", err)
	}
}

// Queue 143: an older program put back after an update names the copy it can
// open - the newest one, not one of a schema it does not know either.
func TestNewerSchemaNamesTheCopyToPutBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mayak.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	name := func(stamp string) string { return path + ".pre-v999-" + stamp + ".bak" }
	older, good, tooNew := name("20260101T000000Z"), name("20260102T000000Z"), name("20260103T000000Z")
	for _, f := range []string{older, good} {
		if err := copyWhole(db, path, f); err != nil {
			t.Fatal(err)
		}
	}
	db.Exec("PRAGMA user_version = 998")
	if err := copyWhole(db, path, tooNew); err != nil {
		t.Fatal(err)
	}
	db.Exec("PRAGMA user_version = 999")
	db.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), `mayak restore "`+good+`"`) {
		t.Fatalf("want the way back by %s, got %v", good, err)
	}
}

func TestPendingMigrationBacksUpFirstAndIsAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mayak.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	all, _ := migrations()
	broken := append(all, migration{len(all) + 1, "9999_broken.sql", "CREATE TABLE extra (x INTEGER); SELECT no_such_function();"})
	if err := migrate(db, path, broken); err == nil {
		t.Fatal("broken migration succeeded")
	}
	if ok, _ := tableExists(db, "extra"); ok {
		t.Error("half-applied migration left a table behind")
	}
	if v, _ := userVersion(db); v != len(all) {
		t.Errorf("user_version moved to %d", v)
	}
	good := append(all, migration{len(all) + 1, "9999_good.sql", "CREATE TABLE extra (x INTEGER);"})
	if err := migrate(db, path, good); err != nil {
		t.Fatal(err)
	}
	backups, _ := filepath.Glob(path + ".pre-v*.bak")
	if len(backups) != 2 {
		t.Errorf("want a backup before each attempt, got %v", backups)
	}
}

// Two connections interleave read-then-write transactions (the CLI adding a
// user while the server stores poll results): the second waits instead of
// failing with SQLITE_BUSY.
func TestConcurrentWriteTransactionsWait(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mayak.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	txA, err := a.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	txA.QueryRow("SELECT COUNT(*) FROM users").Scan(&n)
	done := make(chan error, 1)
	go func() {
		txB, err := b.Begin() // waits for A's write lock (busy_timeout) instead of failing
		if err != nil {
			done <- err
			return
		}
		b2 := 0
		txB.QueryRow("SELECT COUNT(*) FROM users").Scan(&b2)
		if _, err := txB.Exec("INSERT INTO users (username, password_hash) VALUES ('b', 'x')"); err != nil {
			txB.Rollback()
			done <- err
			return
		}
		done <- txB.Commit()
	}()
	time.Sleep(200 * time.Millisecond)
	if _, err := txA.Exec("INSERT INTO users (username, password_hash) VALUES ('a', 'x')"); err != nil {
		t.Fatal(err)
	}
	if err := txA.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("second writer failed instead of waiting: %v", err)
	}
}
