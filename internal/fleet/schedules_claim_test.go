package fleet

import (
	"context"
	"errors"
	"testing"
	"time"
)

// newRun: a command_runs row for ScheduleStarted to point at (run_id is a foreign key).
func newRun(t *testing.T, s *Store) int64 {
	t.Helper()
	res, err := s.DB.Exec(`INSERT INTO command_runs (username, command, stop_after, stop_percent, check_reachable, status, total, started_at, kind)
		VALUES ('ops', 'scheduled upgrade', 1, 0, 1, 'running', 1, 1, 'upgrade')`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func scheduleStatus(t *testing.T, s *Store, id int64) string {
	t.Helper()
	var st string
	if err := s.DB.QueryRow("SELECT status FROM upgrade_schedules WHERE id=?", id).Scan(&st); err != nil {
		t.Fatal(err)
	}
	return st
}

// REVIEW S2: of a cancel and a start at the same moment exactly one wins.
// The scheduler claims (pending -> starting) before anything is written to a
// router; a cancel after the claim is refused, a claim after a cancel fails.
func TestCancelAndClaimNeverBothWin(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)

	// claim first: the cancel is refused, the start goes on
	a, _ := s.CreateUpgradeSchedule(ctx, UpgradeSchedule{Username: "ops", RunAt: 1, Plan: []ScheduleItem{}})
	if ok, err := s.ClaimSchedule(ctx, a); err != nil || !ok {
		t.Fatalf("claim of a pending schedule: %v %v", ok, err)
	}
	if err := s.CancelUpgradeSchedule(ctx, a); !errors.Is(err, ErrConflict) {
		t.Fatalf("cancel of a starting schedule: %v, want a conflict", err)
	}
	if err := s.ScheduleStarted(ctx, a, newRun(t, s)); err != nil {
		t.Fatal(err)
	}
	if st := scheduleStatus(t, s, a); st != "running" {
		t.Fatalf("status %q, want running", st)
	}

	// cancel first: the claim fails, nothing may start
	b, _ := s.CreateUpgradeSchedule(ctx, UpgradeSchedule{Username: "ops", RunAt: 1, Plan: []ScheduleItem{}})
	if err := s.CancelUpgradeSchedule(ctx, b); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ClaimSchedule(ctx, b); err != nil || ok {
		t.Fatalf("claim of a cancelled schedule: %v %v, want false", ok, err)
	}
	if err := s.ScheduleStarted(ctx, b, newRun(t, s)); !errors.Is(err, ErrConflict) {
		t.Fatalf("started on a cancelled schedule: %v, want a conflict", err)
	}
	if st := scheduleStatus(t, s, b); st != "cancelled" {
		t.Fatalf("status %q, want cancelled", st)
	}
}

// A start put off to the next tick hands the claim back; one cut off by a
// restart stays "starting" and is due, so the scheduler can end it.
func TestReleasedClaimIsPendingAndStaleOneIsDue(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	a, _ := s.CreateUpgradeSchedule(ctx, UpgradeSchedule{Username: "ops", RunAt: 1, Plan: []ScheduleItem{}})
	if ok, _ := s.ClaimSchedule(ctx, a); !ok {
		t.Fatal("not claimed")
	}
	if err := s.ReleaseSchedule(ctx, a); err != nil {
		t.Fatal(err)
	}
	if st := scheduleStatus(t, s, a); st != "pending" {
		t.Fatalf("released: status %q, want pending", st)
	}
	if err := s.CancelUpgradeSchedule(ctx, a); err != nil {
		t.Fatalf("a released schedule can be cancelled again: %v", err)
	}

	b, _ := s.CreateUpgradeSchedule(ctx, UpgradeSchedule{Username: "ops", RunAt: 1, Plan: []ScheduleItem{}})
	if ok, _ := s.ClaimSchedule(ctx, b); !ok {
		t.Fatal("not claimed")
	}
	due, err := s.DueUpgradeSchedules(ctx, time.UnixMilli(2))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range due {
		if x.ID == b && x.Status == "starting" {
			found = true
		}
	}
	if !found {
		t.Fatal("a schedule left starting is not due - a restart would leave it forever")
	}
	if err := s.ScheduleEndedPaused(ctx, b, "stopped", "interrupted", "paused"); err != nil {
		t.Fatal(err)
	}
	if st := scheduleStatus(t, s, b); st != "stopped" {
		t.Fatalf("status %q, want stopped", st)
	}
	if p, _ := s.SchedulesPaused(ctx); p.Reason != "paused" {
		t.Fatalf("pause %q", p.Reason)
	}
}
