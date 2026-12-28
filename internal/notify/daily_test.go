package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/secret"
	"mayak/internal/store"
)

// The morning summary (queue 54): once a day at its hour, per webhook about
// its own routers, without what is acknowledged or paused.
func TestDailySummary(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	add := func(name, status, set string, tags ...string) int64 {
		t.Helper()
		host := "10.9.0." + string(rune('1'+len(name)%9))
		id, err := st.CreateDevice(ctx, fleet.DeviceInput{Name: &name, Host: &host, Tags: &tags})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE devices SET status=?`+set+` WHERE id=?`, status, id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	day := time.Date(2026, 12, 23, 7, 30, 0, 0, time.Local)
	ago := func(d time.Duration) int64 { return day.Add(30 * time.Minute).Add(-d).UnixMilli() }

	down := add("gw-down", "offline", "", "core")
	exec(`UPDATE devices SET last_seen=? WHERE id=?`, ago(5*time.Hour), down)
	add("fine", "online", ", routeros='7.23.4'", "core")
	add("elsewhere", "auth-failed", "", "other")
	known := add("known", "offline", "", "core")
	if err := st.AddAcks(ctx, fleet.AckInput{Kind: "status", DeviceIDs: []int64{known}, Ref: "offline", Reason: "r", By: "t"}); err != nil {
		t.Fatal(err)
	}
	add("paused", "offline", ", enabled=0", "core")
	hours := 24
	if err := st.SetSchedule(ctx, fleet.Schedule{Scope: "global", IntervalHours: hours}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetBackupAttempt(ctx, down, day, "no answer from 10.9.0.8"); err != nil {
		t.Fatal(err)
	}
	for id, seen := range map[string]int64{"CVE-2026-1": ago(100 * 24 * time.Hour), "CVE-2026-2": ago(time.Hour)} {
		exec(`INSERT INTO cves (id, published, modified, data, first_seen) VALUES (?, '', '', '{}', ?)`, id, seen)
	}

	got := make(chan string, 20)
	recv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- r.URL.Path + " " + string(b)
	}))
	t.Cleanup(recv.Close)
	hook := func(path string, in fleet.WebhookInput) {
		t.Helper()
		in.Name, in.Format, in.URL = path, "ntfy", recv.URL+path
		if _, err := st.SaveWebhook(ctx, 0, in, "", "test"); err != nil {
			t.Fatal(err)
		}
	}
	hook("/core", fleet.WebhookInput{Events: []string{"summary.daily"}, Tags: []string{"core"}, Lang: "ru"})
	hook("/fine", fleet.WebhookInput{Events: []string{"summary.daily"}, Tags: []string{"none"}})
	hook("/not", fleet.WebhookInput{Events: []string{"device.offline"}})

	look := func(now time.Time) map[string]string {
		t.Helper()
		s := &Service{Store: st, Client: http.DefaultClient, CVEs: func(_ context.Context, v string) ([]string, error) {
			if v == "7.23.4" {
				return []string{"CVE-2026-1", "CVE-2026-2"}, nil
			}
			return nil, nil
		}}
		s.init()
		if err := s.dailyCheck(ctx, now, 8); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for {
			select {
			case m := <-got:
				path, body, _ := strings.Cut(m, " ")
				if out[path] != "" {
					t.Errorf("%s told twice", path)
				}
				out[path] = body
			case <-time.After(300 * time.Millisecond):
				return out
			}
		}
	}
	if m := look(day); len(m) != 0 {
		t.Fatalf("before the hour: %v", m)
	}
	m := look(day.Add(30 * time.Minute))
	want := "Маяк, 2026-12-23: на связи 1 из 3.\nНе в сети (1): gw-down — 5 ч\nРезервные копии не удались (1): gw-down\nНовые уязвимости (1): CVE-2026-2 (роутеров: 1)"
	if m["/core"] != want {
		t.Errorf("got\n%s\nwant\n%s", m["/core"], want)
	}
	if m["/fine"] != "Mayak, 2026-12-23: 0 of 0 routers online.\nNothing needs attention." || len(m) != 2 {
		t.Errorf("the others: %v", m)
	}
	if m := look(day.Add(3 * time.Hour)); len(m) != 0 {
		t.Errorf("the same day again, after a restart: %v", m)
	}
	if m := look(day.Add(27 * time.Hour)); len(m) != 2 { // Mayak was stopped at 8
		t.Errorf("the next day, late: %v", m)
	}

	// installed after the hour: today is not made up for, tomorrow is told
	exec(`DELETE FROM settings WHERE key=?`, dailyKey)
	if m := look(day.Add(48*time.Hour + 5*time.Hour)); len(m) != 0 {
		t.Errorf("the first look, after the hour: %v", m)
	}
	if m := look(day.Add(73 * time.Hour)); len(m) != 2 {
		t.Errorf("the day after: %v", m)
	}
}

// Queue 61: a router that stopped sending its log is in the summary, until
// that silence is acknowledged.
func TestDailySilentLog(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	name, host := "gw", "192.0.2.1"
	id, err := st.CreateDevice(ctx, fleet.DeviceInput{Name: &name, Host: &host})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE devices SET status='online'"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := st.InsertLogs(ctx, []fleet.LogRow{{TS: now.Add(-50 * time.Hour).UnixMilli(), DeviceID: &id, Src: host, Severity: 6, Message: "m"}}); err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: st, LogSilence: &fleet.LogSilence{Hours: func() int { return 48 }, Listening: now.Add(-3 * time.Hour)}}
	text := func() string {
		t.Helper()
		f, err := s.fleetState(ctx, now)
		if err != nil {
			t.Fatal(err)
		}
		return dailyText("ru", dailyEvent(f.daily(&fleet.Webhook{}, now), now).Data)
	}
	if got := text(); !strings.Contains(got, "Требует внимания (1): gw — перестал присылать журнал") {
		t.Errorf("got %s", got)
	}
	// queue 70: how many rules of the reference configuration, never which
	s.Differing = func(context.Context) (map[int64]int, error) { return map[int64]int{id: 2}, nil }
	if got := text(); !strings.Contains(got, "\nОтличаются от эталона (1): gw (правил: 2)") {
		t.Errorf("got %s", got)
	}
	s.Differing = nil
	silent, _ := st.SilentLogs(ctx, &auth.User{Role: "superadmin"}, s.LogSilence)
	until := now.Add(time.Hour)
	if err := st.AddAcks(ctx, fleet.AckInput{Kind: "log-silent", DeviceIDs: []int64{id}, Ref: silent[0].AckRef, Reason: "r", By: "t", Until: &until}); err != nil {
		t.Fatal(err)
	}
	if got := text(); !strings.Contains(got, "Замечаний нет") {
		t.Errorf("acknowledged, still told: %s", got)
	}
}

// Queue 60: the text of backup.changed names who changed it, or says that
// it is not known and why.
func TestChangedByText(t *testing.T) {
	who := func(n int) []any {
		var out []any
		for i := range n {
			out = append(out, map[string]any{"account": "a" + string(rune('1'+i)), "from": "192.0.2.7", "via": "ssh", "changes": 2})
		}
		return out
	}
	for _, c := range []struct {
		data map[string]any
		want string
	}{
		{map[string]any{"logged": false, "changedBy": who(0)}, "; the router sent no log for that time"},
		{map[string]any{"logged": true, "changedBy": who(0)}, "; its log names nobody"},
		{map[string]any{"logged": true, "changedBy": who(1)}, "; by its log: a1 from 192.0.2.7 (ssh) ×2"},
	} {
		if got := changedBy("en", c.data); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
	if got := changedBy("en", map[string]any{"logged": true, "changedBy": who(8)}); !strings.HasSuffix(got, ", 3 more") {
		t.Errorf("a long list: %q", got)
	}
	p := withoutAddresses(payload{Data: map[string]any{"changedBy": who(1)}})
	if from := p.Data["changedBy"].([]any)[0].(map[string]any)["from"]; from != noAddress {
		t.Errorf("the address is still there: %v", from)
	}
}

// The address filter reaches into the lists of the summary.
func TestDailyWithoutAddresses(t *testing.T) {
	ev := dailyEvent(daily{Total: 1, Offline: []dailyItem{{Name: "gw 192.0.2.7"}}}, time.Now())
	ev.Summary = Text("en", ev, nil)
	p := withoutAddresses(payload{Summary: ev.Summary, Data: ev.Data})
	name := p.Data["offline"].([]any)[0].(map[string]any)["name"]
	if strings.Contains(p.Summary, "192.0.2.7") || name != "gw [address]" {
		t.Errorf("%q, %v", p.Summary, name)
	}
}

// Queue 172: important changes nobody has seen are in the morning summary,
// how many and on which router, never what.
func TestDailyNamesImportantChanges(t *testing.T) {
	ev := dailyEvent(daily{Online: 2, Total: 2, Changes: []dailyItem{{Name: "gw", N: 3}}}, time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC))
	for lang, want := range map[string]string{"en": "Important changes of settings, not seen yet (1): gw (3)", "ru": "Важные изменения настроек, ещё не просмотрены (1): gw (3)"} {
		if got := dailyText(lang, ev.Data); !strings.Contains(got, want) {
			t.Errorf("%s: %s", lang, got)
		}
	}
	if got := dailyText("en", dailyEvent(daily{Online: 1, Total: 1}, time.Now()).Data); !strings.Contains(got, "Nothing needs attention") {
		t.Errorf("a quiet day: %s", got)
	}
}
