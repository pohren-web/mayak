package storetest

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"mayak/internal/store"
)

func schema(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := db.Query(`SELECT type || ' ' || name || ' ' || coalesce(sql, '') FROM sqlite_schema ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, "\n")
}

// The copy is what the migrations make, and one test's rows are not seen by
// the next.
func TestCopyIsAMigratedDatabaseOfItsOwn(t *testing.T) {
	real, err := store.Open(filepath.Join(t.TempDir(), "real.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer real.Close()
	a := Open(t, filepath.Join(t.TempDir(), "a.db"))
	if schema(t, a) != schema(t, real) {
		t.Error("the copy has another schema than a migrated database")
	}
	var v int
	if err := a.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil || v != store.Schema() {
		t.Errorf("user_version %d, want %d (%v)", v, store.Schema(), err)
	}
	if _, err := a.Exec(`CREATE TABLE only_here (x)`); err != nil {
		t.Fatal(err)
	}
	b := Open(t, filepath.Join(t.TempDir(), "b.db"))
	if schema(t, b) != schema(t, real) {
		t.Error("a copy sees what another test did")
	}
}
