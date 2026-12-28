package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
)

// CopyInfo describes a finished copy of the database.
type CopyInfo struct {
	File   string `json:"file"`
	Bytes  int64  `json:"bytes"`
	Schema int    `json:"schema"`
}

// BackupTo writes a consistent copy of the database at path into dst while
// the server may keep running (`mayak backup`, SPEC M7.10): VACUUM INTO reads
// one snapshot of the database, and writers go on meanwhile (WAL). The copy
// is opened and checked - integrity and the schema version of the source -
// before it is reported; a failed check removes it. The source is never
// migrated or created, dst is never overwritten.
func BackupTo(path, dst string) (CopyInfo, error) {
	if _, err := os.Stat(path); err != nil {
		return CopyInfo{}, fmt.Errorf("database %s: %w", path, err)
	}
	if _, err := os.Stat(dst); err == nil {
		return CopyInfo{}, fmt.Errorf("%s exists: refusing to overwrite it", dst)
	} else if !errors.Is(err, os.ErrNotExist) {
		return CopyInfo{}, err
	}
	q := url.Values{}
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", DefaultBusyTimeout.Milliseconds()))
	db, err := sql.Open("sqlite", fileURI(path)+"?"+q.Encode())
	if err != nil {
		return CopyInfo{}, err
	}
	defer db.Close()
	var schema int
	if err := db.QueryRow("PRAGMA user_version").Scan(&schema); err != nil {
		return CopyInfo{}, fmt.Errorf("reading %s: %w", path, err)
	}
	if _, err := db.Exec("VACUUM INTO ?", dst); err != nil {
		os.Remove(dst)
		return CopyInfo{}, fmt.Errorf("copy to %s: %w", dst, err)
	}
	if err := checkCopy(dst, schema); err != nil {
		os.Remove(dst)
		return CopyInfo{}, err
	}
	st, err := os.Stat(dst)
	if err != nil {
		return CopyInfo{}, err
	}
	return CopyInfo{File: dst, Bytes: st.Size(), Schema: schema}, nil
}

func checkCopy(dst string, schema int) error {
	cp, err := sql.Open("sqlite", fileURI(dst)+"?mode=ro")
	if err != nil {
		return err
	}
	defer cp.Close()
	var ok string
	if err := cp.QueryRow("PRAGMA integrity_check").Scan(&ok); err != nil || ok != "ok" {
		return fmt.Errorf("the copy %s failed its check: %q %v", dst, ok, err)
	}
	var v int
	if err := cp.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != schema {
		return fmt.Errorf("the copy %s has schema %d, the source %d (%v)", dst, v, schema, err)
	}
	return nil
}
