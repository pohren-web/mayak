package fleet

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"mayak/internal/secret"
	"mayak/internal/store"
)

// A schedule that stops ends and pauses the others in one write: while the
// database refuses writes, neither happens (the scheduler tries again at its
// next tick); never an ended schedule without the pause.
func TestScheduleEndedPausedIsOneWrite(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "mayak.db")
	db, err := store.OpenWith(path, store.Options{BusyTimeout: 300 * time.Millisecond}) // refused soon, not after the default wait
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	s := &Store{DB: db, Box: box}

	id, err := s.CreateUpgradeSchedule(ctx, UpgradeSchedule{Username: "ops", RunAt: 1, Plan: []ScheduleItem{}})
	if err != nil {
		t.Fatal(err)
	}

	// another process holds the write lock (as the `mayak user` CLI may)
	other, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=busy_timeout(0)")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	lock, err := other.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}

	if err := s.ScheduleEndedPaused(ctx, id, "stopped", "1 of 1 router(s) failed", "scheduled upgrade stopped"); err == nil {
		t.Fatal("written while another process held the write lock")
	}
	assertSchedule(t, s, id, "pending", "")

	if _, err := lock.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	lock.Close()
	if err := s.ScheduleEndedPaused(ctx, id, "stopped", "1 of 1 router(s) failed", "scheduled upgrade stopped"); err != nil {
		t.Fatal(err)
	}
	assertSchedule(t, s, id, "stopped", "scheduled upgrade stopped")
}

func assertSchedule(t *testing.T, s *Store, id int64, status, pause string) {
	t.Helper()
	ctx := context.Background()
	var got string
	if err := s.DB.QueryRowContext(ctx, "SELECT status FROM upgrade_schedules WHERE id=?", id).Scan(&got); err != nil {
		t.Fatal(err)
	}
	p, err := s.SchedulesPaused(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != status || p.Reason != pause {
		t.Fatalf("schedule %q, pause %q; want %q, %q", got, p.Reason, status, pause)
	}
	if pause != "" && p.ScheduleID != id {
		t.Fatalf("paused by schedule %d, want %d", p.ScheduleID, id)
	}
}
