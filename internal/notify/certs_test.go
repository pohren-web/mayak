package notify

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/secret"
	"mayak/internal/store"
)

// A router's certificate is told once when it comes within the days set,
// once more when it has ended, again when it is renewed and its new end comes
// near; an acknowledged one is not told (SPEC M16.7).
func TestCertWarnings(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	name, host := "r1", "10.9.0.1"
	id, err := st.CreateDevice(ctx, fleet.DeviceInput{Name: &name, Host: &host})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	poll := func(certs ...fleet.CertSnap) {
		t.Helper()
		ts, err := st.PollTargets(ctx)
		if err != nil || len(ts) != 1 {
			t.Fatal(ts, err)
		}
		if _, err := st.RecordPoll(ctx, ts[0], fleet.Snapshot{Status: "online", Certs: certs}); err != nil {
			t.Fatal(err)
		}
	}
	s := &Service{Store: st}
	s.init()
	told := func(at time.Time) []string {
		t.Helper()
		if err := s.certCheck(ctx, 30, at); err != nil {
			t.Fatal(err)
		}
		var out []string
		for {
			select {
			case ev := <-s.queue:
				if ev.Type != "certificate.expiring" || ev.DeviceID != id {
					t.Fatalf("event %+v", ev)
				}
				out = append(out, ev.Data["name"].(string)+map[bool]string{true: ":expired", false: ":soon"}[ev.Data["expired"].(bool)])
			default:
				return out
			}
		}
	}
	same := func(got []string, want ...string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("told %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("told %v, want %v", got, want)
			}
		}
	}

	web := now.Add(10 * 24 * time.Hour)
	poll(fleet.CertSnap{Name: "web", Expires: web}, fleet.CertSnap{Name: "ca", Expires: now.Add(900 * 24 * time.Hour)},
		fleet.CertSnap{Name: "old", Expires: now.Add(-time.Hour)})
	same(told(now), "old:expired", "web:soon") // the earliest end first; an ended one is told as ended only
	same(told(now.Add(time.Minute)))           // not again
	poll(fleet.CertSnap{Name: "web", Expires: web}, fleet.CertSnap{Name: "ca", Expires: now.Add(900 * 24 * time.Hour)})
	same(told(web.Add(time.Minute)), "web:expired") // it has ended

	renewed := now.Add(20 * 24 * time.Hour)
	poll(fleet.CertSnap{Name: "web", Expires: renewed})
	same(told(now), "web:soon") // renewed: another end, told again

	poll(fleet.CertSnap{Name: "web", Expires: renewed}, fleet.CertSnap{Name: "vpn", Expires: now.Add(5 * 24 * time.Hour)})
	if err := st.AddAcks(ctx, fleet.AckInput{Kind: "certificate", DeviceIDs: []int64{id}, Ref: "vpn", Reason: "replaced next week", By: "admin",
		Until: ptr(now.Add(7 * 24 * time.Hour))}); err != nil {
		t.Fatal(err)
	}
	same(told(now)) // acknowledged: not told
}

func ptr[T any](v T) *T { return &v }
