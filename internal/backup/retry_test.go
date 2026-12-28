package backup

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"mayak/internal/fleet"
)

// Audit D37: a scheduled backup that failed is tried again three times, not
// only a day later; one that went well is not.
func TestFailedBackupIsTriedAgain(t *testing.T) {
	sc := fleet.Schedule{IntervalHours: 24, StartMinute: 120}
	slot := time.Date(2026, 12, 20, 2, 0, 0, 0, time.UTC)
	var tries []string
	last, seen := fleet.BackupAttempt{At: slot.Add(-24 * time.Hour).UnixMilli()}, true
	for now := slot; now.Before(slot.Add(24 * time.Hour)); now = now.Add(time.Minute) {
		if run, retry := due(now, sc, last, seen, 0); run {
			tries = append(tries, now.Format("15:04"))
			if retry != (len(tries) > 1) {
				t.Errorf("%s: retry %v", now, retry)
			}
			last = fleet.BackupAttempt{At: now.UnixMilli(), Failed: true}
		}
	}
	if len(tries) != 4 || tries[1] != "02:30" || tries[2] != "04:00" || tries[3] != "08:00" {
		t.Errorf("tries: %v", tries)
	}
	if run, _ := due(slot.Add(20*time.Hour), sc, fleet.BackupAttempt{At: slot.UnixMilli()}, true, slot.Add(19*time.Hour).UnixMilli()); run {
		t.Error("a good backup is taken again")
	}
	if run, retry := due(slot, sc, fleet.BackupAttempt{}, false, 0); !run || retry {
		t.Error("a device never backed up is due")
	}
}

// Queue 89: a router away at the slot and at every try after it gets its
// backup when it answers again, not a day later.
func TestBackupWhenTheRouterIsBack(t *testing.T) {
	sc := fleet.Schedule{IntervalHours: 24, StartMinute: 120}
	slot := time.Date(2026, 12, 20, 2, 0, 0, 0, time.UTC)
	// tries of a day in which every try fails; back: when the router came
	// back, as known at a time
	tries := func(back func(now time.Time) time.Time) (out []string) {
		last, seen := fleet.BackupAttempt{At: slot.Add(-24 * time.Hour).UnixMilli()}, true
		for now := slot; now.Before(slot.Add(24 * time.Hour)); now = now.Add(time.Minute) {
			b := int64(0)
			if at := back(now); !at.IsZero() {
				b = at.UnixMilli()
			}
			if run, _ := due(now, sc, last, seen, b); run {
				out = append(out, now.Format("15:04"))
				last = fleet.BackupAttempt{At: now.UnixMilli(), Failed: true}
			}
		}
		return out
	}
	// switched on in the morning: at once, and twice more should that fail too
	morning := slot.Add(7*time.Hour + 20*time.Second)
	got := tries(func(now time.Time) time.Time {
		if now.Before(morning) {
			return time.Time{}
		}
		return morning
	})
	if want := []string{"02:00", "02:30", "04:00", "08:00", "09:01", "09:11", "10:01"}; !slices.Equal(got, want) {
		t.Errorf("a router back at 09:00:\n got %v\nwant %v", got, want)
	}
	// one that comes back every other minute all day: a try each 10 minutes at most
	got = tries(func(now time.Time) time.Time { return now.Truncate(2 * time.Minute) })
	if len(got) < 100 || len(got) > 150 {
		t.Errorf("a router that comes and goes: %d tries in a day", len(got))
	}
	for i := 1; i < len(got); i++ {
		a, _ := time.Parse("15:04", got[i-1])
		b, _ := time.Parse("15:04", got[i])
		if d := (b.Sub(a) + 24*time.Hour) % (24 * time.Hour); d < between {
			t.Fatalf("tries at %s and %s", got[i-1], got[i])
		}
	}
}

// The same through the schedule: what the polls recorded decides.
func TestScheduledBackupAfterAnOutage(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	dev := addDevice(t, s, "night-off", "ssh")
	ex := &fakeExporter{}
	ex.text.Store(export("night-off"))
	svc := &Service{Store: s, Exporter: ex}
	svc.init()
	now := time.Now()
	hour := now.UTC().Add(-3 * time.Hour) // the slot was three hours ago
	if err := s.SetSchedule(ctx, fleet.Schedule{Scope: "global", IntervalHours: 24, StartMinute: hour.Hour()*60 + hour.Minute()}); err != nil {
		t.Fatal(err)
	}
	tick := func() int32 {
		before := ex.calls.Load()
		var wg sync.WaitGroup
		svc.startDue(ctx, &wg)
		wg.Wait()
		return ex.calls.Load() - before
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	ms := func(d time.Duration) int64 { return now.Add(d).UnixMilli() }
	// the last try, 40 minutes ago, found it away
	s.SetBackupAttempt(ctx, dev.ID, now.Add(-40*time.Minute), "timeout")
	exec("UPDATE devices SET status='offline' WHERE id=?", dev.ID)
	exec("INSERT INTO outages (device_id, iface, kind, from_ts, to_ts, ended) VALUES (?, '', 'offline', ?, ?, 0)", dev.ID, ms(-4*time.Hour), ms(-time.Minute))
	if n := tick(); n != 0 {
		t.Fatal("asked while it is away")
	}
	exec("UPDATE outages SET ended=1 WHERE device_id=?", dev.ID)
	if n := tick(); n != 0 {
		t.Fatal("asked although its last poll did not find it online")
	}
	exec("UPDATE devices SET status='online' WHERE id=?", dev.ID)
	if n := tick(); n != 1 {
		t.Fatalf("it answers again: %d exports", n)
	}
	if n := count(t, s, "SELECT COUNT(*) FROM backups WHERE device_id=? AND trigger='schedule'", dev.ID); n != 1 {
		t.Fatalf("%d backups stored", n)
	}
	if n := tick(); n != 0 {
		t.Fatal("taken again although it went well")
	}
}
