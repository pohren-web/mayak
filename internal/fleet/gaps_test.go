package fleet

import (
	"context"
	"testing"
	"time"

	"mayak/internal/auth"
)

// SPEC M3.5: a hole in a device's history is reported with its length, and
// told apart from a time when Mayak polled nothing at all; a device is
// judged only from when it was added, and a scoped user sees only theirs
// while Mayak's own gaps still count every device.
func TestHistoryGaps(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	if _, err := s.DB.Exec("INSERT INTO sites (id, name) VALUES (1, 'A'), (2, 'B')"); err != nil {
		t.Fatal(err)
	}
	site := func(n int64) func(*DeviceInput) {
		return func(in *DeviceInput) { in.SiteID = Opt[int64]{Set: true, V: n} }
	}
	a := addDevice(t, s, "a", site(1))
	b := addDevice(t, s, "b", site(2))
	late := addDevice(t, s, "late", site(1))
	off := addDevice(t, s, "off", site(1))
	for id, created := range map[int64]string{a: "2026-09-01 00:00:00", b: "2026-09-01 00:00:00", late: "2026-09-01 11:02:00", off: "2026-09-01 00:00:00"} {
		at, _ := time.ParseInLocation(time.DateTime, created, time.UTC)
		s.DB.Exec("UPDATE devices SET created_at = ? WHERE id = ?", at.UnixMilli(), id) // epoch ms since 0065
	}
	s.DB.Exec("UPDATE devices SET enabled = 0 WHERE id = ?", off)

	poll := func(id int64, when string) {
		t.Helper()
		at(t, when)
		if !record(t, s, id, Snapshot{Status: "online", CPU: f64(1)}) {
			t.Fatal("poll not recorded")
		}
	}
	// 10:00–12:00 every 5 minutes; a misses 10:30–10:55 (30 min), nobody
	// polls 11:30–11:40 (Mayak down, 15 min), b misses 11:50 alone (5 min)
	for m := 0; m < 120; m += 5 {
		ts := "2026-09-01 " + hm(10*60+m) + ":30"
		if m >= 90 && m < 105 {
			continue
		}
		if !(m >= 30 && m < 60) {
			poll(a, ts)
		}
		if m != 110 {
			poll(b, ts)
		}
		if m >= 65 {
			poll(late, ts)
		}
	}

	// after Mayak's gap b comes back 10 minutes later than a and late:
	// those 10 minutes are b's own, below 15 the whole hole is Mayak's
	// (a 5-minute edge must not make it b's); at 5 it is b's, 10 min of it
	s.DB.Exec("DELETE FROM metrics_5m WHERE device_id = ? AND ts IN (?, ?)", b, msAt(t, "2026-09-01 11:45:00"), msAt(t, "2026-09-01 11:50:00"))

	// a poll that failed is no history: a's hole stays
	at(t, "2026-09-01 10:40:30")
	record(t, s, a, Snapshot{Status: "offline"})

	at(t, "2026-09-01 12:10:30") // judged up to 12:00 (two buckets of slack)
	admin := &auth.User{ID: 1, Role: "admin", AllSites: true}
	r, err := s.HistoryGaps(ctx, admin, "24h", 5)
	if err != nil {
		t.Fatal(err)
	}
	if r.To != "2026-09-01 12:00:00" || r.Checked != 3 {
		t.Fatalf("report to %s, %d devices checked", r.To, r.Checked)
	}
	// before 10:00 nobody had a row either: that is Mayak's too (00:00 → 10:00)
	if len(r.Mayak) != 2 || r.Mayak[1].From != "2026-09-01 11:30:00" || r.Mayak[1].Minutes != 15 {
		t.Fatalf("mayak gaps %+v", r.Mayak)
	}
	got := map[string]DeviceGaps{}
	for _, d := range r.Devices {
		got[d.Name] = d
	}
	ga := got["a"].Gaps
	if len(ga) != 3 || ga[1].From != "2026-09-01 10:30:00" || ga[1].Minutes != 30 || ga[1].Cause != "device" || ga[2].Cause != "mayak" {
		t.Fatalf("a: %+v", ga)
	}
	gb := got["b"].Gaps
	if len(gb) != 2 || gb[1].From != "2026-09-01 11:30:00" || gb[1].Minutes != 25 || gb[1].DeviceMinutes != 10 || gb[1].Cause != "device" {
		t.Fatalf("b: %+v", gb)
	}
	// late was added at 11:02: judged from 11:05, so only Mayak's 11:30 gap
	gl := got["late"]
	if len(gl.Gaps) != 1 || gl.Gaps[0].Cause != "mayak" || gl.Checked != 55 {
		t.Fatalf("late: %+v", gl)
	}
	if _, ok := got["off"]; ok {
		t.Fatal("a disabled device is not judged")
	}
	if r.Devices[0].Name != "a" { // the most missing first
		t.Fatalf("order %s", r.Devices[0].Name)
	}

	// at least 15: b's 25-minute hole is 10 minutes its own, so Mayak's
	r, _ = s.HistoryGaps(ctx, admin, "24h", 15)
	for _, d := range r.Devices {
		if d.Name == "b" && (len(d.Gaps) != 2 || d.Gaps[1].Minutes != 25 || d.Gaps[1].Cause != "mayak") {
			t.Fatalf("b at 15 min: %+v", d.Gaps)
		}
	}

	// at least 20 minutes: Mayak's 15 minutes drop out
	r, _ = s.HistoryGaps(ctx, admin, "24h", 20)
	for _, d := range r.Devices {
		for _, g := range d.Gaps {
			if g.Minutes < 20 {
				t.Fatalf("%s: %+v shorter than 20 min", d.Name, g)
			}
		}
	}

	// a site-1 viewer: b is not theirs, yet Mayak's gap is the same
	viewer := &auth.User{ID: 2, Role: "viewer", SiteScope: []int64{1}}
	r, _ = s.HistoryGaps(ctx, viewer, "24h", 5)
	if r.Checked != 2 || len(r.Mayak) != 2 {
		t.Fatalf("viewer: %d checked, mayak %+v", r.Checked, r.Mayak)
	}
	for _, d := range r.Devices {
		if d.Name == "b" {
			t.Fatal("viewer sees b")
		}
	}
}

func hm(min int) string {
	return string(rune('0'+min/600)) + string(rune('0'+min/60%10)) + ":" + string(rune('0'+min%60/10)) + string(rune('0'+min%10))
}
