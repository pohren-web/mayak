package ops

import (
	"context"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// Write-path audit A1: an upgrade scheduled for the night, and Mayak was off
// (or its computer asleep) then. It must not begin when Mayak comes back, in
// the middle of a working day; one a few minutes late (Mayak itself was being
// updated) does.
func TestAMissedScheduleDoesNotStartLate(t *testing.T) {
	for _, c := range []struct {
		name        string
		late        time.Duration
		ticked      time.Duration // the last tick before this one, so long ago; 0 = Mayak has just started
		runs        bool
		status, why string
	}{
		{"just started, hours late", 6 * time.Hour, 0, false, "failed", "passed while Mayak was not running"},
		{"woken from sleep, hours late", 6 * time.Hour, 7 * time.Hour, false, "failed", "passed while Mayak was not running"},
		{"just started, minutes late", 5 * time.Minute, 0, true, "running", ""},
		{"was running all the time", 6 * time.Hour, 10 * time.Second, true, "running", ""}, // waited for a pause or another run
	} {
		t.Run(c.name, func(t *testing.T) {
			st, a, u, targets := opsFixture(t)
			ctx := context.Background()
			if _, err := st.DB.Exec(`UPDATE devices SET routeros='7.23.5', channel='stable', status='online'`); err != nil {
				t.Fatal(err)
			}
			if err := st.SetReleases(ctx, []fleet.ReleaseRow{{Channel: "stable", Version: "7.24.4", CheckedAt: time.Now().UnixMilli()}}); err != nil {
				t.Fatal(err)
			}
			id, err := st.CreateUpgradeSchedule(ctx, fleet.UpgradeSchedule{UserID: &u.ID, Username: "ops", RunAt: time.Now().Add(-c.late).UnixMilli(), StopAfter: 1,
				Plan: []fleet.ScheduleItem{{DeviceID: targets[0].ID, Name: "gw-a", From: "7.23.5", To: "7.24.4", Channel: "stable"}}})
			if err != nil {
				t.Fatal(err)
			}
			f := &fakeRouter{installed: "7.23.5", latest: "7.24.4", versions: []string{"7.24.4"}}
			r := &Runner{Store: st, User: a.UserByID, Exec: f}
			s := &Scheduler{Store: st, Runner: r, User: a.UserByID, Upgrader: &Upgrader{Exec: poller.Executor(f), Timing: fast,
				Backup: func(context.Context, fleet.Target) (string, error) { return "backup 7 (complete)", nil }}}
			if c.ticked != 0 {
				now := time.Now()
				s.last, s.since = now.Add(-c.ticked), now.Add(-24*time.Hour)
			}
			s.Tick(ctx)
			r.Wait()
			var status, reason string
			if err := st.DB.QueryRow("SELECT status, COALESCE(reason, '') FROM upgrade_schedules WHERE id=?", id).Scan(&status, &reason); err != nil {
				t.Fatal(err)
			}
			if f.installCalled() != c.runs || status != c.status || !strings.Contains(reason, c.why) {
				t.Fatalf("installed %v, %s: %q", f.installCalled(), status, reason)
			}
			if p, err := st.SchedulesPaused(ctx); err != nil || (p.Reason != "") == c.runs {
				t.Fatalf("paused %q, %v", p.Reason, err)
			}
		})
	}
}
