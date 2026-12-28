package store

import (
	"os"
	"path/filepath"
	"testing"
)

// Audit D49: a folder with # or % in its name holds the database itself.
func TestOddFolderNames(t *testing.T) {
	for _, name := range []string{"a#b", "a%20b", "100%", "a b"} {
		dir := filepath.Join(t.TempDir(), name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "mayak.db")
		db, err := Open(path)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		db.Close()
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%s: the database is not in its folder: %v", name, err)
		}
	}
}
