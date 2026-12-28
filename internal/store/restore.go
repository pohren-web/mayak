package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"mayak/internal/secret"
)

// Putting a copy of the database back (SPEC M7.10, queues 62 and 93): what
// is done with the files; internal/fullcopy puts it together. The database in
// use is set aside, never deleted.

var (
	// ErrInUse: the server (or something else) has the database open.
	ErrInUse = errors.New("the database is in use")
	// ErrNotCopy: something else than a database of Mayak.
	ErrNotCopy = errors.New("this is not a copy of Mayak's database")
	// ErrDamaged: a database, but not whole.
	ErrDamaged = errors.New("the copy is damaged")
)

// Newer: what is said of a copy with a schema this program does not know.
func Newer(schema int) error {
	return fmt.Errorf("the copy was made by a newer Mayak (schema %d, this one knows %d): install that version first", schema, Schema())
}

// CopyState: what a copy is, before it replaces anything.
type CopyState struct {
	Schema, Program int // the copy's schema version and this program's
	Devices, Users  int
	Secrets, Opened int // encrypted values in the copy; of them, those the key opens
	Bytes           int64
	Modified        time.Time
}

// InspectCopy checks the copy at path: a whole Mayak database, not newer than
// this program, and how many of its secrets box opens (nil: no key). The
// file is only read, without a lock or a side file.
func InspectCopy(path string, box *secret.Box) (CopyState, error) {
	var c CopyState
	st, err := os.Stat(path)
	if err != nil {
		return c, err
	}
	if !st.Mode().IsRegular() {
		return c, errors.New("not a file")
	}
	c.Bytes, c.Modified = st.Size(), st.ModTime()
	if w, err := os.Stat(path + "-wal"); err == nil && w.Size() > 0 {
		return c, errors.New("there is a -wal file beside it: it is a database in use, not a finished copy. Make one with `mayak backup --to FILE`")
	}
	db, err := sql.Open("sqlite", fileURI(path)+"?mode=ro&immutable=1")
	if err != nil {
		return c, err
	}
	defer db.Close()
	var ok string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&ok); err != nil && strings.Contains(err.Error(), "not a database") {
		return c, ErrNotCopy
	} else if err != nil {
		slog.Warn("a copy that is not whole", "file", path, "err", err)
		return c, ErrDamaged
	} else if ok != "ok" {
		slog.Warn("a copy that is not whole", "file", path, "found", ok)
		return c, ErrDamaged
	}
	for _, t := range []string{"users", "devices"} {
		if there, err := tableExists(db, t); err != nil || !there {
			return c, ErrNotCopy
		}
	}
	all, err := migrations()
	if err != nil {
		return c, err
	}
	c.Program = len(all)
	if c.Schema, err = userVersion(db); err != nil {
		return c, err
	}
	if c.Schema > c.Program {
		return c, Newer(c.Schema)
	}
	if err := db.QueryRow("SELECT (SELECT COUNT(*) FROM devices), (SELECT COUNT(*) FROM users)").Scan(&c.Devices, &c.Users); err != nil {
		return c, err
	}
	for _, s := range []struct{ table, col string }{{"devices", "password_enc"}, {"devices", "write_password_enc"}, {"devices", "snmp_community"}, {"ssh_keys", "private_enc"},
		{"webhooks", "url_enc"}, {"webhooks", "headers_enc"}, {"webhooks", "secret_enc"}, {"users", "totp_secret"}} {
		if err := c.countSecrets(db, box, s.table, s.col); err != nil {
			return c, err
		}
	}
	return c, nil
}

// countSecrets: a column an older schema does not have is passed over.
func (c *CopyState) countSecrets(db *sql.DB, box *secret.Box, table, col string) error {
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?", table, col).Scan(&n); err != nil || n == 0 {
		return err
	}
	rows, err := db.Query("SELECT " + col + " FROM " + table + " WHERE " + col + " <> ''")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return err
		}
		if !secret.LooksEncrypted(v) {
			continue // a community of v0.2.0, still in clear
		}
		c.Secrets++
		if box != nil {
			if _, err := box.Decrypt(v); err == nil {
				c.Opened++
			}
		}
	}
	return rows.Err()
}

// Stamp: the time as the names of files set aside carry it.
func Stamp() string { return time.Now().UTC().Format("20060102T150405Z") }

// sides: the database and what SQLite may keep beside it, that first: a
// database moved without its -wal would lose what is only there, and one put
// beside a strange -wal would take it for its own.
var sides = []string{"-wal", "-shm", ""}

// Prepare makes the copy at path, a file of its own by now, ready to be the
// database: its schema is brought up to date, everybody is signed out
// (sessions ended after the copy was made would be back with it), and with
// does the rest. What can go wrong with a copy goes wrong here, not at the
// start of the server.
func Prepare(path string, with func(*sql.DB) error) error {
	db, err := Open(path)
	if err != nil {
		return fmt.Errorf("the copy cannot be brought up to date: %w", err)
	}
	if _, err = db.Exec("DELETE FROM sessions"); err == nil {
		err = with(db)
	}
	if err = errors.Join(err, db.Close()); err != nil {
		return fmt.Errorf("the copy cannot be prepared: %w", err)
	}
	if _, err := PruneCopies(path, 0); err != nil { // the copy itself is the copy before its migration
		return err
	}
	return Free(path) // one file again, without a -wal
}

// Swap puts the database at src - closed, on the same disk - in place of the
// one at path, which is kept beside it as aside, never deleted. A call after
// a stop in the middle, with the same names, does the rest. ErrInUse:
// somebody has the database open. On an error everything is as it was.
func Swap(src, path, aside string) error {
	if err := Free(path); err != nil {
		return err
	}
	back := func(err error) error {
		for _, s := range sides {
			if fileExists(aside+s) && !fileExists(path+s) {
				err = errors.Join(err, os.Rename(aside+s, path+s))
			}
		}
		return err
	}
	if !fileExists(src) {
		if fileExists(path) {
			return nil // done before the stop
		}
		return back(errors.New("the prepared copy is gone"))
	}
	for _, s := range sides {
		if !fileExists(path + s) {
			continue
		}
		if err := os.Rename(path+s, aside+s); err != nil {
			return back(fmt.Errorf("setting the database aside: %w", err))
		}
	}
	if err := os.Rename(src, path); err != nil {
		return back(err)
	}
	return nil
}

// CopyFile copies src to the new file dst, down to the disk.
func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Sync(), out.Close())
}

// Free makes sure nobody has the database open (ErrInUse): leaving the WAL
// mode needs it alone, and also writes what is in the -wal file into it. A
// database too damaged for that may be replaced all the same; one that is
// not there is free.
func Free(path string) error {
	if !fileExists(path) {
		return nil
	}
	db, err := sql.Open("sqlite", fileURI(path)+"?_pragma=busy_timeout(2000)")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var mode string
	err = db.QueryRow("PRAGMA journal_mode=DELETE").Scan(&mode)
	if err != nil && (strings.Contains(err.Error(), "SQLITE_BUSY") || strings.Contains(err.Error(), "locked")) {
		return ErrInUse
	}
	return nil
}
