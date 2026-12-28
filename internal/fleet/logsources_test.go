package fleet

import (
	"context"
	"testing"
	"time"

	"mayak/internal/auth"
	"mayak/internal/logrules"
)

// Queue 61: a router that used to send its log and stopped is named; not one
// that never did, is offline, or could not be heard because Mayak just started.
func TestLogSources(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	base := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return base }
	ids := map[string]int64{}
	for _, n := range []string{"fresh", "quiet", "never", "offline", "forged"} {
		ids[n] = addDevice(t, s, n, nil)
		if _, err := s.DB.Exec("UPDATE devices SET enabled=1, status=? WHERE id=?", map[bool]string{true: "offline", false: "online"}[n == "offline"], ids[n]); err != nil {
			t.Fatal(err)
		}
	}
	line := func(name string, ago time.Duration, byName bool) {
		t.Helper()
		id := ids[name]
		if err := s.InsertLogs(ctx, []LogRow{{TS: base.Add(-ago).UnixMilli(), DeviceID: &id, Src: "192.0.2.1", Severity: 6, Message: "m", ByName: byName}}); err != nil {
			t.Fatal(err)
		}
	}
	line("fresh", 100*time.Hour, false)
	line("fresh", time.Hour, false)
	line("fresh", 3*time.Hour, false) // a late one does not take the time back
	line("quiet", 60*time.Hour, false)
	line("quiet", time.Minute, true) // its name in somebody else's message
	line("offline", 60*time.Hour, false)
	line("forged", time.Minute, true)

	hours := 48
	w := &LogSilence{Hours: func() int { return hours }, Listening: base.Add(-2 * time.Hour)}
	u := &auth.User{Role: "superadmin"}
	states := func(w *LogSilence) map[string]string {
		t.Helper()
		list, err := s.LogSources(ctx, u, w)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, x := range list {
			out[x.Device] = x.State
		}
		return out
	}
	want := map[string]string{"fresh": "ok", "quiet": "silent", "never": "never", "offline": "idle", "forged": "never"}
	for n, st := range states(w) {
		if st != want[n] {
			t.Errorf("%s: %s, want %s", n, st, want[n])
		}
	}
	silent, err := s.SilentLogs(ctx, u, w)
	if err != nil || len(silent) != 1 || silent[0].Device != "quiet" || silent[0].AckRef != "since 2026-12-19 22:00 UTC" {
		t.Fatalf("silent: %+v %v", silent, err)
	}
	// the lines are removed by the retention, the silence stays known
	if _, err := s.PruneLogs(ctx, 1, 1000, nil); err != nil {
		t.Fatal(err)
	}
	if st := states(w)["quiet"]; st != "silent" {
		t.Errorf("after the retention: %s", st)
	}
	hours = 0
	if got, _ := s.SilentLogs(ctx, u, w); len(got) != 0 {
		t.Error("switched off, still told")
	}
	hours = 48
	for name, w := range map[string]*LogSilence{"no receiver": nil, "just started": {Hours: w.Hours, Listening: base.Add(-10 * time.Minute)}} {
		if got, _ := s.SilentLogs(ctx, u, w); len(got) != 0 {
			t.Errorf("%s: told %v", name, got)
		}
	}
}

// Queue 60: who changed the configuration, from the router's own lines only.
func TestChangedBy(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id := addDevice(t, s, "gw", nil)
	from := time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)
	to := from.Add(24 * time.Hour)
	add := func(at time.Time, msg string, byName bool) {
		t.Helper()
		if err := s.InsertLogs(ctx, []LogRow{{TS: at.UnixMilli(), DeviceID: &id, Src: "192.0.2.1", Severity: 6, Message: msg, ByName: byName}}); err != nil {
			t.Fatal(err)
		}
	}
	if by, logged, err := s.ChangedBy(ctx, id, from, to); err != nil || logged || by != nil {
		t.Fatalf("no log: %v %v %v", by, logged, err)
	}
	change := func(who string) string {
		return "filter rule added by " + who + " (/ip firewall filter add chain=input)"
	}
	add(from.Add(-time.Minute), change("ssh:before@192.0.2.9"), false)
	add(to.Add(time.Minute), change("ssh:after@192.0.2.9"), false)
	add(from.Add(time.Hour), change("ssh:forged@203.0.113.9"), true)
	if by, logged, _ := s.ChangedBy(ctx, id, from, to); logged || len(by) != 0 {
		t.Fatalf("a line by name alone counted: %v %v", by, logged)
	}
	add(from.Add(2*time.Hour), "user ivan logged in from 192.0.2.10 via winbox", false)
	if by, logged, _ := s.ChangedBy(ctx, id, from, to); !logged || len(by) != 0 {
		t.Fatalf("a log without changes: %v %v", by, logged)
	}
	add(from.Add(3*time.Hour), change("ssh:olga@192.0.2.11"), false)
	for range 2 {
		add(from.Add(3*time.Hour), change("winbox-3.41/tcp-msg(winbox):ivan@192.0.2.10/action:12"), false)
	}
	by, logged, err := s.ChangedBy(ctx, id, from, to)
	want := []logrules.Changer{{Account: "ivan", Address: "192.0.2.10", Via: "winbox", Changes: 2}, {Account: "olga", Address: "192.0.2.11", Via: "ssh", Changes: 1}}
	if err != nil || !logged || len(by) != 2 || by[0] != want[0] || by[1] != want[1] {
		t.Fatalf("got %+v %v %v", by, logged, err)
	}
}
