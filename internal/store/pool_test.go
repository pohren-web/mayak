package store

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Connections are kept between uses: ten concurrent workers (the poller)
// do not open and close SQLite connections all the time (database/sql keeps
// two idle connections unless told otherwise).
func TestIdleConnectionsAreKept(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	for round := 0; round < 20; round++ {
		var wg sync.WaitGroup
		for i := 0; i < 10; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				rows, err := db.QueryContext(ctx, "SELECT name FROM sqlite_master")
				if err != nil {
					t.Error(err)
					return
				}
				for rows.Next() {
				}
				time.Sleep(5 * time.Millisecond)
				rows.Close()
			}()
		}
		wg.Wait()
	}
	if st := db.Stats(); st.MaxIdleClosed != 0 || st.OpenConnections > maxIdleConns {
		t.Fatalf("connections closed for lack of idle room: %d, open: %d", st.MaxIdleClosed, st.OpenConnections)
	}
}

// Every connection waits DefaultBusyTimeout for a lock held by another
// process (not the 5 s it had: too short for the Windows CI runner).
func TestBusyTimeoutDefault(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var ms int64
	if err := db.QueryRow("PRAGMA busy_timeout").Scan(&ms); err != nil {
		t.Fatal(err)
	}
	if ms != DefaultBusyTimeout.Milliseconds() {
		t.Fatalf("busy_timeout %d ms, want %d", ms, DefaultBusyTimeout.Milliseconds())
	}
}

// MAYAK_DB_TRACE opens the connections through the tracing wrapper: the
// database works as without it (transactions, statements, a writer waiting
// for another, SQLITE_BUSY passed through).
func TestTracedDatabaseWorks(t *testing.T) {
	t.Setenv("MAYAK_DB_TRACE", "1")
	path := filepath.Join(t.TempDir(), "mayak.db")
	db, err := OpenWith(path, Options{}) // the program's own wait: eight writers on a busy disk need more than 300 ms
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	c, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	traced := false
	c.Raw(func(dc any) error { _, traced = dc.(*conn); return nil })
	c.Close()
	if !traced {
		t.Fatal("MAYAK_DB_TRACE set, but the connections are not traced")
	}
	if _, err := db.ExecContext(ctx, "CREATE TABLE t (n INTEGER)"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, "INSERT INTO t VALUES (?)", i); err != nil {
				t.Error(err)
				return
			}
			time.Sleep(5 * time.Millisecond)
			if err := tx.Commit(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	var n int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM t").Scan(&n); err != nil || n != 8 {
		t.Fatalf("rows %d (%v), want 8", n, err)
	}
	// another process holds the lock: the error comes through unchanged
	other, err := OpenWith(path, Options{BusyTimeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	hasty, err := OpenWith(path, Options{BusyTimeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer hasty.Close()
	tx, err := other.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := hasty.ExecContext(ctx, "INSERT INTO t VALUES (99)"); err == nil || !isBusy(err) {
		t.Fatalf("want SQLITE_BUSY while another holds the lock, got %v", err)
	}
}
