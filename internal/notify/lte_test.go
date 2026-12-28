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

// SPEC M4.8: an LTE limit is told once a month at the warning share and once
// at the limit; a device without a limit, or without LTE, never.
func TestLTELimitWarnings(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	add := func(name, host string) int64 {
		id, err := st.CreateDevice(ctx, fleet.DeviceInput{Name: &name, Host: &host})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	lteID := add("lte-gw", "10.9.0.1")
	add("plain", "10.9.0.2") // no limit, no LTE: never told
	u64 := func(v uint64) *uint64 { return &v }
	poll := func(mb uint64) {
		t.Helper()
		ts, err := st.PollTargets(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, tg := range ts {
			snap := fleet.Snapshot{Status: "online", LTE: []fleet.LTESnap{}}
			name := "ether1"
			if tg.ID == lteID {
				name = "lte1"
				snap.LTE = []fleet.LTESnap{{Port: "lte1", Name: "lte1", Registration: "registered"}}
			}
			snap.Interfaces = []fleet.IfaceSnap{{Name: name, Type: "lte", Running: true, RxBytes: u64(mb * 900_000), TxBytes: u64(mb * 100_000), Secs: 60}}
			if _, err := st.RecordPoll(ctx, tg, snap); err != nil {
				t.Fatal(err)
			}
		}
	}
	limit := 1000
	if err := st.SetLTELimit(ctx, nil, lteID, &limit, 0); err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: st}
	s.init()
	told := func() []string {
		t.Helper()
		if err := s.lteCheck(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		var out []string
		for {
			select {
			case ev := <-s.queue:
				if ev.Type != "lte.limit" || ev.DeviceID != lteID {
					t.Fatalf("event %+v", ev)
				}
				out = append(out, ev.Data["stage"].(string))
			default:
				return out
			}
		}
	}
	poll(500)
	if got := told(); len(got) != 0 {
		t.Fatal("under the warning share:", got)
	}
	poll(350) // 850 of 1000 MB
	if got := told(); len(got) != 1 || got[0] != "warning" {
		t.Fatal(got)
	}
	if got := told(); len(got) != 0 {
		t.Fatal("told twice:", got)
	}
	poll(200) // 1050
	if got := told(); len(got) != 1 || got[0] != "limit" {
		t.Fatal(got)
	}
	if got := told(); len(got) != 0 {
		t.Fatal("told twice:", got)
	}
	u, err := st.LTEMonthUsage(ctx, nil, lteID, time.Now())
	if err != nil || u.RxBytes+u.TxBytes != 1_050_000_000 || *u.LimitMB != 1000 || u.WarnPct != 80 {
		t.Fatalf("%+v %v", u, err)
	}
	bad := 0
	if err := st.SetLTELimit(ctx, nil, lteID, &bad, 0); err == nil {
		t.Fatal("a zero limit")
	}
	if err := st.SetLTELimit(ctx, nil, lteID, &limit, 101); err == nil {
		t.Fatal("101 %")
	}
}
