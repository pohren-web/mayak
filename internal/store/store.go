// Package store opens the SQLite database (pure Go, no cgo) and applies
// numbered migrations tracked in PRAGMA user_version (REVIEW MNT-1).
package store

import (
	"cmp"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

type migration struct {
	version int
	name    string
	sql     string
}

func migrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, e := range entries {
		num, _, ok := strings.Cut(e.Name(), "_")
		v, err := strconv.Atoi(num)
		if !ok || err != nil {
			return nil, fmt.Errorf("migration %s: name must start with a number", e.Name())
		}
		body, err := migrationFiles.ReadFile("migrations/" + e.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, migration{v, e.Name(), string(body)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	for i, m := range out {
		if m.version != i+1 {
			return nil, fmt.Errorf("migrations must be numbered 1..N without gaps (got %s)", m.name)
		}
	}
	return out, nil
}

// Schema: the version of the schema this program makes.
func Schema() int {
	all, err := migrations()
	if err != nil {
		panic(err) // embedded files with a wrong name: no build of ours passes its tests with them
	}
	return len(all)
}

// DefaultBusyTimeout: how long a write waits for the write lock (SQLite's
// busy handler: sleep and try again) before it fails with SQLITE_BUSY. 5 s
// was too short on the Windows CI runner, where commits are several times
// slower than on Linux and come in slow stretches (ADR-0010).
const DefaultBusyTimeout = 15 * time.Second

// Options for OpenWith; the zero value means the defaults.
type Options struct {
	BusyTimeout time.Duration
}

// maxIdleConns: connections kept open between uses. database/sql keeps 2 by
// default, so with ten poll workers it opened and closed about eight SQLite
// connections a second (each one parsing the schema again; on Windows three
// file handles per open, the lock dance of a WAL close).
const maxIdleConns = 16

// fileURI: the path as the "file:" address SQLite reads. In it % # ? mean
// something: a folder with one of them in its name was cut there, and the
// database made beside it (audit D49).
func fileURI(path string) string {
	return "file:" + uriPath.Replace(filepath.ToSlash(path))
}

var uriPath = strings.NewReplacer("%", "%25", "#", "%23", "?", "%3f")

// Open opens (creating if needed) the database and brings the schema up to date.
func Open(path string) (*sql.DB, error) { return OpenWith(path, Options{}) }

// OpenWith is Open with options (tests use a short busy timeout).
func OpenWith(path string, o Options) (*sql.DB, error) {
	busy := o.BusyTimeout
	if busy <= 0 {
		busy = DefaultBusyTimeout
	}
	q := url.Values{}
	for _, p := range []string{fmt.Sprintf("busy_timeout(%d)", busy.Milliseconds()), "journal_mode(WAL)", "foreign_keys(1)", "synchronous(NORMAL)"} {
		q.Add("_pragma", p)
	}
	// Every explicit transaction here writes. BEGIN IMMEDIATE takes the write
	// lock up front and waits on busy_timeout; a deferred transaction that reads
	// first and writes later gets SQLITE_BUSY at once when another process (the
	// server's poller, the `mayak` CLI) committed in between.
	q.Set("_txlock", "immediate")
	dsn := fileURI(path) + "?" + q.Encode()
	var db *sql.DB
	if t := newTracer(); t != nil {
		db = sql.OpenDB(&connector{dsn: dsn, drv: &sqlite.Driver{}, trace: t})
	} else {
		var err error
		if db, err = sql.Open("sqlite", dsn); err != nil {
			return nil, err
		}
	}
	db.SetMaxIdleConns(maxIdleConns)
	db.SetConnMaxIdleTime(5 * time.Minute)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	all, err := migrations()
	if err == nil {
		err = migrate(db, path, all)
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func userVersion(db *sql.DB) (int, error) {
	var v int
	err := db.QueryRow("PRAGMA user_version").Scan(&v)
	return v, err
}

func tableExists(db *sql.DB, name string) (bool, error) {
	var n int
	err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?", name).Scan(&n)
	return n > 0, err
}

func migrate(db *sql.DB, path string, all []migration) error {
	current, err := userVersion(db)
	if err != nil {
		return err
	}
	// A database created by the Node v0.2.0 server has the 0001 tables but
	// user_version 0: adopt it as version 1 instead of re-running 0001.
	if current == 0 {
		legacy, err := tableExists(db, "users")
		if err != nil {
			return err
		}
		if legacy {
			if _, err := db.Exec("PRAGMA user_version = 1"); err != nil {
				return err
			}
			current = 1
			slog.Info("adopted existing v0.2.0 database as schema version 1")
		}
	}
	if current > len(all) {
		return fmt.Errorf("database schema version %d is newer than this program (%d): refusing to run an older version on it. Nothing was changed. %s", current, len(all), wayBack(path, len(all)))
	}
	if current == len(all) {
		return nil
	}
	if current > 0 {
		backup := backupName(path, len(all))
		if err := copyWhole(db, path, backup); err != nil {
			return fmt.Errorf("backup before migration: %w", err)
		}
		slog.Info("database backed up before migration", "file", backup)
	}
	for _, m := range all[current:] {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(m.sql); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", m.name, err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", m.version)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migration %s: %w", m.name, err)
		}
		slog.Info("migration applied", "name", m.name)
	}
	return nil
}

// wayBack: what to do after an older program was put back on a newer database
// (rehearsal of queue 143): the newest copy made before a migration that this
// program can open, and the command. It has to be this program's: a newer one
// would bring the copy up to its own schema at once.
func wayBack(path string, known int) string {
	copies, _ := Copies(path)
	for i := len(copies) - 1; i >= 0; i-- {
		db, err := sql.Open("sqlite", fileURI(copies[i])+"?mode=ro&immutable=1")
		if err != nil {
			continue
		}
		v, err := userVersion(db)
		db.Close()
		if err == nil && v > 0 && v <= known {
			return fmt.Sprintf("To stay on this version, put back the copy made before the update, with this same program (what was done since then is lost): mayak restore \"%s\"", copies[i])
		}
	}
	return "Install the newer version again, or put back a copy made before the update, with this same program: mayak restore FILE"
}

// partSuffix: a copy still being written.
const partSuffix = ".part"

// copyWhole writes the copy under another name and renames it when it is whole.
// A large database takes a minute; stopped in the middle, half a copy looked
// like any other and took the place of a good one (load check 2026-12-24). What
// an earlier attempt left goes first: it may be as large as the database.
func copyWhole(db *sql.DB, path, dst string) error {
	if entries, err := os.ReadDir(filepath.Dir(path)); err == nil {
		for _, e := range entries {
			rest, ok := strings.CutPrefix(e.Name(), filepath.Base(path))
			rest = strings.TrimSuffix(rest, "-journal")
			if name, part := strings.CutSuffix(rest, partSuffix); ok && part && copyRe.FindString(name) == name && e.Type().IsRegular() {
				os.Remove(filepath.Join(filepath.Dir(path), e.Name())) // still there: only the space is lost
			}
		}
	}
	part := dst + partSuffix
	if _, err := db.Exec("VACUUM INTO ?", part); err != nil {
		os.Remove(part)
		return err
	}
	return os.Rename(part, dst)
}

// backupName returns an unused file name: a retried migration within the same
// second must not collide with the previous attempt's backup.
func backupName(path string, target int) string {
	stamp := time.Now().UTC().Format("20060102T150405Z")
	name := fmt.Sprintf("%s.pre-v%d-%s.bak", path, target, stamp)
	for i := 2; fileExists(name); i++ {
		name = fmt.Sprintf("%s.pre-v%d-%s-%d.bak", path, target, stamp, i)
	}
	return name
}

var copyRe = regexp.MustCompile(`\.pre-v\d+-(\d{8}T\d{6}Z)(?:-(\d+))?\.bak$`)

// Copies: the copies of the database at path that were made before a
// migration, the oldest first.
func Copies(path string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	type found struct {
		name, stamp string
		n           int
	}
	var list []found
	for _, e := range entries {
		rest, ok := strings.CutPrefix(e.Name(), filepath.Base(path))
		m := copyRe.FindStringSubmatch(rest)
		if !ok || m == nil || m[0] != rest || !e.Type().IsRegular() {
			continue
		}
		n, _ := strconv.Atoi(m[2])
		list = append(list, found{e.Name(), m[1], n})
	}
	slices.SortFunc(list, func(a, b found) int { return cmp.Or(cmp.Compare(a.stamp, b.stamp), cmp.Compare(a.n, b.n)) })
	out := make([]string, len(list))
	for i, f := range list {
		out[i] = filepath.Join(filepath.Dir(path), f.name)
	}
	return out, nil
}

// PruneCopies deletes those copies but the newest keep (audit D21: every
// upgrade with a migration left a whole database behind). It touches no other
// file: not the copies `mayak backup` made.
func PruneCopies(path string, keep int) (deleted []string, err error) {
	list, err := Copies(path)
	if err != nil || len(list) <= keep {
		return nil, err
	}
	for _, f := range list[:len(list)-keep] {
		if e := os.Remove(f); e != nil {
			err = errors.Join(err, e)
			continue
		}
		deleted = append(deleted, f)
	}
	return deleted, err
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
