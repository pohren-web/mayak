package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Audit D21: only the copies made before a migration are deleted, the newest
// stay, and no other file is touched.
func TestPruneCopies(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "mayak.db")
	others := []string{"mayak.db", "mayak.db-wal", "mayak-before-0.7.41.db", "mayak.db.pre-v60-notes.bak", "mayak.db.pre-v60-20261201T000000Z.bak.txt",
		"old-mayak.db.pre-v1-20200101T000000Z.bak", "mayak.db.bak"}
	copies := []string{"mayak.db.pre-v9-20261101T000000Z.bak", "mayak.db.pre-v50-20261216T100000Z.bak", "mayak.db.pre-v50-20261216T100000Z-2.bak",
		"mayak.db.pre-v64-20261218T100000Z.bak", "mayak.db.pre-v67-20261221T100000Z.bak"}
	for _, f := range append(slices.Clone(others), copies...) {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	os.Mkdir(filepath.Join(dir, "mayak.db.pre-v1-20200101T000000Z.bak"), 0o700)
	gone, err := PruneCopies(db, 3)
	if err != nil || len(gone) != 2 || filepath.Base(gone[0]) != copies[0] || filepath.Base(gone[1]) != copies[1] {
		t.Fatalf("deleted %v, %v", gone, err)
	}
	for _, f := range append(others, copies[2:]...) {
		if !fileExists(filepath.Join(dir, f)) {
			t.Errorf("%s is gone", f)
		}
	}
	if gone, err := PruneCopies(db, 3); err != nil || len(gone) != 0 {
		t.Errorf("again: %v %v", gone, err)
	}
	// the name the migration gives is one that is recognised
	if name := filepath.Base(backupName(db, 68)); copyRe.FindString(name[len("mayak.db"):]) == "" {
		t.Errorf("%s is not recognised", name)
	}
}

// Stopped in the middle, the copy before a migration must not look like a whole
// one: it would push a good one out (load check 2026-12-24).
func TestHalfACopyIsNoCopy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mayak.db")
	half := path + ".pre-v94-20261224T123027Z.bak.part"
	other := filepath.Join(dir, "notes.part")
	for _, f := range []string{half, half + "-journal", other} {
		if err := os.WriteFile(f, []byte("half"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if list, err := Copies(path); err != nil || len(list) != 0 {
		t.Fatal("half a copy is listed", list, err)
	}
	db, err := sql.Open("sqlite", fileURI(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE t (x); INSERT INTO t VALUES (7); PRAGMA user_version = 5"); err != nil {
		t.Fatal(err)
	}
	dst := backupName(path, 6)
	if err := copyWhole(db, path, dst); err != nil {
		t.Fatal(err)
	}
	if err := checkCopy(dst, 5); err != nil {
		t.Error(err)
	}
	for _, f := range []string{half, half + "-journal", dst + partSuffix} {
		if fileExists(f) {
			t.Error("still there:", f)
		}
	}
	if !fileExists(other) {
		t.Error("a file of somebody else is gone")
	}
	if list, err := Copies(path); err != nil || len(list) != 1 {
		t.Error(list, err)
	}
}
