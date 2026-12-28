package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// REVIEW BUG-9 (queue 26): migration 0065 turns the time strings of devices
// into epoch ms — the same instant, NULL kept NULL — and a device added
// afterwards without times gets created_at/updated_at from the trigger.
func TestDeviceTimesBecomeEpochMs(t *testing.T) {
	all, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mayak.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrate(db, path, all[:64]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO devices (name, host, last_check, last_seen, created_at, updated_at, update_checked_at, host2_since, host2_checked_at)
		VALUES ('a', '10.0.0.1', '2026-12-18 10:20:30', NULL, '2026-01-02 03:04:05', '2026-12-18 10:20:31', NULL, '2026-12-01 00:00:00', '2026-12-18 10:00:00')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	db, err = Open(path) // applies 0065, a backup first
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var check, created, updated, since, checked int64
	var seen, upd sql.NullInt64
	var typ string
	if err := db.QueryRow(`SELECT last_check, last_seen, created_at, updated_at, update_checked_at, host2_since, host2_checked_at, typeof(last_check)
		FROM devices WHERE name = 'a'`).Scan(&check, &seen, &created, &updated, &upd, &since, &checked, &typ); err != nil {
		t.Fatal(err)
	}
	want := map[string][2]int64{
		"last_check": {check, 1797589230000}, "created_at": {created, 1767323045000}, "updated_at": {updated, 1797589231000},
		"host2_since": {since, 1796083200000}, "host2_checked_at": {checked, 1797588000000},
	}
	for col, v := range want {
		if v[0] != v[1] {
			t.Errorf("%s = %d, want %d", col, v[0], v[1])
		}
	}
	if seen.Valid || upd.Valid || typ != "integer" {
		t.Errorf("last_seen %v, update_checked_at %v (want NULL); typeof %s", seen, upd, typ)
	}

	if _, err := db.Exec(`INSERT INTO devices (name, host) VALUES ('b', '10.0.0.2')`); err != nil {
		t.Fatal(err)
	}
	var c, u sql.NullInt64
	var fresh bool
	if err := db.QueryRow(`SELECT created_at, updated_at, created_at > 1767323045000 AND created_at <= CAST(unixepoch('subsec') * 1000 AS INTEGER)
		FROM devices WHERE name = 'b'`).Scan(&c, &u, &fresh); err != nil {
		t.Fatal(err)
	}
	if !c.Valid || !u.Valid || !fresh {
		t.Errorf("a new device: created_at %v, updated_at %v, now-ish %v", c, u, fresh)
	}
}
