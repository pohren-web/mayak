// Package storetest gives tests a database of the current schema quickly: the
// migrations run once per test program, every test gets a copy of the file.
// With the race detector on a CI runner a hundred migrations take seconds, and
// a package of a hundred tests did not end in ten minutes. The migrations
// themselves are tested in internal/store.
package storetest

import (
	"database/sql"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"mayak/internal/store"
)

var template = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "mayak-storetest-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "mayak.db")
	db, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		db.Close()
		return nil, err
	}
	if err := db.Close(); err != nil { // everything is in the one file now
		return nil, err
	}
	return os.ReadFile(path)
})

// Open opens a new, empty database of the current schema at path, which must
// not exist yet; it is closed when the test ends.
func Open(t testing.TB, path string) *sql.DB {
	t.Helper()
	b, err := template()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}
