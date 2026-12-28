package fleet

import (
	"context"
	"testing"
	"time"

	"mayak/internal/auth"
)

// Queue 55: up and down are counted poll by poll; time Mayak was not polling
// is in neither, an uplink is not judged while its router does not answer,
// and a scoped user sees their own sites only.
func TestAvailability(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	s.PollEvery = func() time.Duration { return time.Minute }
	if _, err := s.DB.Exec("INSERT INTO sites (id, name) VALUES (1, 'A'), (2, 'B')"); err != nil {
		t.Fatal(err)
	}
	site := func(n int64) func(*DeviceInput) {
		return func(in *DeviceInput) { in.SiteID = Opt[int64]{Set: true, V: n} }
	}
	a, b := addDevice(t, s, "a", site(1)), addDevice(t, s, "b", site(2))
	clock := time.Date(2026, 9, 10, 12, 0, 0, 0, time.Local)
	old := now
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = old })
	poll := func(id int64, after time.Duration, status string, uplink ...bool) { // running, probe answers
		t.Helper()
		clock = clock.Add(after)
		snap := Snapshot{Status: status}
		if len(uplink) == 2 {
			snap.Interfaces = []IfaceSnap{{Name: "ether1", Comment: "WAN", Uplink: true, Running: uplink[0]}, {Name: "ether9", Uplink: true, Disabled: true}, {Name: "ether2"}}
			state := "answers"
			if !uplink[1] {
				state = "silent"
			}
			if err := s.RecordLinkProbe(ctx, id, "ether1", LinkProbe{State: state}, clock); err != nil {
				t.Fatal(err)
			}
		}
		if !record(t, s, id, snap) {
			t.Fatal("not recorded")
		}
		if _, err := s.DB.Exec("UPDATE devices SET last_check=? WHERE id=?", clock.UnixMilli(), id); err != nil { // the test's clock
			t.Fatal(err)
		}
	}
	const m = time.Minute
	poll(a, 0, "online", true, true) // the first: nothing to account for yet
	poll(a, m, "online", true, true)
	poll(a, m, "online", false, true) // the link goes down: 1 min
	poll(a, m, "offline")             // the router: 2 min; the uplink is not judged
	poll(a, m, "offline")
	poll(a, m, "auth-failed")         // it answers
	poll(a, m, "online", true, true)  // the link is back
	poll(a, m, "online", true, false) // the provider is silent: 1 min
	poll(a, 3*time.Hour, "offline")   // Mayak was stopped: not counted, an outage from now on
	poll(a, m, "offline")             // 1 min
	poll(b, m, "online")
	poll(b, m, "online")

	all := &auth.User{Role: "superadmin"}
	rep, err := s.Availability(ctx, all, clock)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Month != "2026-09" || rep.Since == nil || *rep.Since != "2026-09-10" || len(rep.Routers) != 2 || len(rep.Uplinks) != 1 || len(rep.Sites) != 2 {
		t.Fatalf("%+v", rep)
	}
	if r := rep.Routers[0]; r.Device != "a" || r.Up != 5*60 || r.Down != 3*60 || r.Outages != 2 || r.Longest != 120 || *r.Percent != 62.5 {
		t.Errorf("router a: %+v %v", r, *r.Percent)
	}
	if l := rep.Uplinks[0]; l.Iface != "ether1" || l.Up != 2*60 || l.Down != 2*60 || l.Outages != 2 {
		t.Errorf("uplink: %+v", l)
	}
	if r := rep.Routers[1]; r.Device != "b" || *r.Percent != 100 || r.Up != 60 {
		t.Errorf("router b: %+v", r)
	}
	kinds := ""
	for _, o := range rep.Outages {
		kinds += o.Kind + " "
	}
	if kinds != "offline silent offline down " || !rep.Outages[0].Ongoing || rep.Outages[2].Ongoing || rep.Outages[2].Seconds != 120 {
		t.Errorf("outages %s: %+v", kinds, rep.Outages)
	}
	scoped, err := s.Availability(ctx, &auth.User{Role: "viewer", SiteScope: []int64{2}}, clock)
	if err != nil || len(scoped.Routers) != 1 || scoped.Routers[0].Device != "b" || len(scoped.Outages) != 0 || len(scoped.Uplinks) != 0 {
		t.Errorf("scoped: %+v, %v", scoped, err)
	}
	if other, err := s.Availability(ctx, all, clock.AddDate(0, -1, 0)); err != nil || len(other.Routers)+len(other.Outages) != 0 {
		t.Errorf("another month: %+v, %v", other, err)
	}

	// paused: not going on any more; and old days go
	s.DB.Exec("UPDATE devices SET enabled=0, status='disabled' WHERE id=?", a)
	if rep, _ = s.Availability(ctx, all, clock); rep.Outages[0].Ongoing {
		t.Error("an outage of a paused router goes on")
	}
	clock = clock.AddDate(2, 0, 0)
	if err := s.PruneAvailability(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	s.DB.QueryRow("SELECT (SELECT COUNT(*) FROM availability) + (SELECT COUNT(*) FROM outages)").Scan(&n)
	if n != 0 {
		t.Errorf("%d rows left", n)
	}
}
