package notify

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/store"
)

// Queue 163: a silence is told once, its end once; an acknowledged one never.
func TestLogSilenceIsTold(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := &fleet.Store{DB: db}
	r, err := db.Exec("INSERT INTO devices (name, host, status, enabled) VALUES ('r', '192.0.2.1', 'online', 1)")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := r.LastInsertId()
	s := &Service{Store: st, LogSilence: &fleet.LogSilence{Hours: func() int { return 48 }, Listening: time.Now().Add(-2 * time.Hour)}}
	s.init()
	told := func() (out []string) {
		t.Helper()
		if err := s.silenceCheck(ctx); err != nil {
			t.Fatal(err)
		}
		for {
			select {
			case ev := <-s.queue:
				if ev.DeviceID != id {
					t.Fatalf("%+v", ev)
				}
				out = append(out, ev.Type)
			default:
				return out
			}
		}
	}
	heard := func(ago time.Duration) {
		t.Helper()
		if err := st.InsertLogs(ctx, []fleet.LogRow{{TS: time.Now().Add(-ago).UnixMilli(), DeviceID: &id, Src: "192.0.2.1", Severity: 6, Message: "x"}}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(what string, got []string, want ...string) {
		t.Helper()
		if len(got) != len(want) || len(got) > 0 && got[0] != want[0] {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	want("never sent one", told())
	heard(60 * time.Hour)
	want("silent", told(), "log.silent")
	want("still silent", told())
	heard(time.Minute)
	want("heard", told(), "log.heard")
	want("goes on", told())
	if _, err := db.Exec("UPDATE log_seen SET last_at=?", time.Now().Add(-50*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	silent, err := st.SilentLogs(ctx, &auth.User{Role: "superadmin"}, s.LogSilence)
	if err != nil || len(silent) != 1 {
		t.Fatal(silent, err)
	}
	until := time.Now().Add(24 * time.Hour)
	if err := st.AddAcks(ctx, fleet.AckInput{Kind: "log-silent", DeviceIDs: []int64{id}, Ref: silent[0].AckRef, Reason: "moved", By: "t", Until: &until}); err != nil {
		t.Fatal(err)
	}
	want("acknowledged", told())
	heard(0)
	want("its end", told())
}
