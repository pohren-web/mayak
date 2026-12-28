package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `mayak backup` (M7.10): a consistent copy of a live database without
// stopping the server - VACUUM INTO, checked before it is called a copy.
func TestBackupToCopiesALiveDatabase(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "mayak.db")
	db, err := Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("INSERT INTO sites (name) VALUES ('HQ'), ('Branch')"); err != nil {
		t.Fatal(err)
	}
	var want int
	db.QueryRow("PRAGMA user_version").Scan(&want)

	// the source stays open (a running server holds it) while the copy is made
	dst := filepath.Join(dir, "copy", "mayak.db")
	os.MkdirAll(filepath.Dir(dst), 0o700)
	info, err := BackupTo(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if info.Schema != want || info.Bytes <= 0 {
		t.Fatalf("copy info %+v, want schema %d", info, want)
	}
	cp, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dst)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	var n, ver int
	cp.QueryRow("SELECT COUNT(*) FROM sites").Scan(&n)
	cp.QueryRow("PRAGMA user_version").Scan(&ver)
	if n != 2 || ver != want {
		t.Fatalf("copy has %d sites, schema %d; want 2, %d", n, ver, want)
	}
	// the source is still usable by its owner
	if _, err := db.Exec("INSERT INTO sites (name) VALUES ('After')"); err != nil {
		t.Fatalf("the source after the copy: %v", err)
	}

	// never over an existing file, never out of nothing
	if _, err := BackupTo(src, dst); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("a second copy over the first: %v", err)
	}
	missing := filepath.Join(dir, "none.db")
	if _, err := BackupTo(missing, filepath.Join(dir, "x.db")); err == nil {
		t.Fatal("a copy of a database that does not exist")
	}
	if _, err := os.Stat(missing); err == nil {
		t.Fatal("asking for a copy created the missing database")
	}
}
