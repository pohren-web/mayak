package fleet

import (
	"context"
	"testing"
	"time"

	"mayak/internal/auth"
)

// Queue 76: a month on one page: outages of a minute and more by length, the
// first backup of a router is no change, a RouterOS version seen changing is
// kept once, and a scoped user sees their own sites only.
func TestMonthReport(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	s.PollEvery = func() time.Duration { return time.Minute }
	if _, err := s.DB.Exec("INSERT INTO sites (id, name) VALUES (1, 'A'), (2, 'B')"); err != nil {
		t.Fatal(err)
	}
	site := func(n int64) func(*DeviceInput) {
		return func(in *DeviceInput) { in.SiteID = Opt[int64]{Set: true, V: n} }
	}
	a, b := addDevice(t, s, "a", site(1)), addDevice(t, s, "b", site(2))
	clock := time.Date(2026, 9, 30, 12, 0, 0, 0, time.Local)
	old := now
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = old })
	poll := func(id int64, after time.Duration, status, version string) {
		t.Helper()
		clock = clock.Add(after)
		snap := Snapshot{Status: status}
		if version != "" {
			snap.RouterOS = &version
		}
		if !record(t, s, id, snap) {
			t.Fatal("not recorded")
		}
		if _, err := s.DB.Exec("UPDATE devices SET last_check=? WHERE id=?", clock.UnixMilli(), id); err != nil {
			t.Fatal(err)
		}
	}
	const m = time.Minute
	poll(a, 0, "online", "7.23.4") // the first version read is no upgrade
	poll(a, m, "offline", "")
	poll(a, m, "online", "7.24.4")
	poll(a, m, "online", "7.24.4")
	for range 3 {
		poll(a, m, "offline", "")
	}
	poll(a, m, "online", "7.24.4")
	poll(b, 0, "online", "7.24.1")
	poll(b, m, "online", "7.24.1")
	backup := func(id int64, at time.Time, complete bool, text string) {
		t.Helper()
		if _, err := s.DB.Exec("INSERT INTO backups (device_id, created_at, checked_at, sha256, size, complete, trigger, content) VALUES (?,?,?,?,1,?,'schedule',x'00')", id, at.UnixMilli(), at.UnixMilli(), text, complete); err != nil {
			t.Fatal(err)
		}
	}
	first := time.Date(2026, 9, 1, 0, 0, 0, 0, time.Local)
	backup(a, first.AddDate(0, 0, -3), true, "1")
	backup(a, first, true, "2")
	backup(a, first.AddDate(0, 0, 5), false, "cut")
	backup(a, first.AddDate(0, 0, 9), true, "3")
	backup(a, first.AddDate(0, 1, 0), true, "4") // October
	backup(b, first.AddDate(0, 0, 2), true, "1") // the first of b

	all := &auth.User{Role: "superadmin"}
	r, err := s.MonthReport(ctx, all, clock)
	if err != nil {
		t.Fatal(err)
	}
	if r.Month != "2026-09" || r.RoutersAll != 2 || len(r.Routers) != 1 || r.Routers[0].Device != "a" || r.OutagesAll != 2 || len(r.Sites) != 2 {
		t.Errorf("%+v", r)
	}
	if len(r.Outages) != 2 || r.Outages[0].Seconds != 180 || r.Outages[1].Seconds != 60 {
		t.Errorf("outages: %+v", r.Outages)
	}
	if r.Percent == nil || *r.Percent != 50 { // a: 3 up, 4 down; b: 1 up
		t.Errorf("percent: %v", *r.Percent)
	}
	if len(r.Configs) != 1 || r.Configs[0].Device != "a" || r.Configs[0].Times != 2 || r.Configs[0].LastAt != first.AddDate(0, 0, 9).UnixMilli() {
		t.Errorf("configurations: %+v", r.Configs)
	}
	if len(r.Versions) != 1 || r.Versions[0].From != "7.23.4" || r.Versions[0].To != "7.24.4" || r.VersionsFrom == nil {
		t.Errorf("versions: %+v", r.Versions)
	}
	scoped, err := s.MonthReport(ctx, &auth.User{Role: "viewer", SiteScope: []int64{2}}, clock)
	if err != nil || scoped.RoutersAll != 1 || len(scoped.Routers)+len(scoped.Outages)+len(scoped.Configs)+len(scoped.Versions) != 0 || scoped.VersionsFrom != nil {
		t.Errorf("scoped: %+v, %v", scoped, err)
	}
	if next, err := s.MonthReport(ctx, all, clock.AddDate(0, 1, 0)); err != nil || len(next.Configs) != 1 || len(next.Versions) != 0 || next.Percent != nil {
		t.Errorf("October: %+v, %v", next, err)
	}
	clock = clock.AddDate(0, 0, AvailabilityDays+1)
	if err := s.PruneAvailability(ctx); err != nil {
		t.Fatal(err)
	}
	if r, err := s.MonthReport(ctx, all, first); err != nil || len(r.Versions) != 0 {
		t.Errorf("old versions stay: %+v, %v", r.Versions, err)
	}
}
