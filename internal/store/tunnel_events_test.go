package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// Queue 209: the tunnels known before the update are remembered from it on;
// what cannot be read as a list of tunnels does not stop the start.
func TestTunnelEventsStart(t *testing.T) {
	all, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mayak.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrate(db, path, all[:102]); err != nil {
		t.Fatal(err)
	}
	for id, tunnels := range []any{nil, "null", "", "{broken", "[]", `["text"]`, `{"id":"x"}`,
		`[{"id":"*1","up":true},{"id":"*2","up":false},{"id":"*2","up":true},{"up":true},{"id":"*3"}]`} {
		if _, err := db.Exec("INSERT INTO devices (id, name, host, method) VALUES (?, ?, ?, 'ssh')", id+1, id, id); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("INSERT INTO router_state (device_id, tunnels) VALUES (?, ?)", id+1, tunnels); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if db, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got string
	if err := db.QueryRow("SELECT group_concat(device_id || tunnel || up || first, ' ') FROM (SELECT * FROM tunnel_events ORDER BY tunnel)").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "8*111 8*201" {
		t.Errorf("%q", got)
	}
}
