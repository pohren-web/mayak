package fleet

import (
	"context"
	"math"
	"testing"
	"time"

	"mayak/internal/auth"
)

func answered(sent, received int, rtt, jitter float64) LinkProbe {
	low, high := rtt-1, rtt+2
	return LinkProbe{State: "answers", Sent: &sent, Received: &received, RTT: &rtt, RTTMin: &low, RTTMax: &high, Jitter: &jitter, Pairs: received - 1}
}

// Queue 92: the history of an uplink's pings: per probe and per hour; the
// requests of a probe nobody answered are not in the loss, it is counted as
// silent; a probe the router could not make counts nowhere.
func TestLinkHistory(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	root := &auth.User{ID: 1, Role: "admin", AllSites: true}
	id := addDevice(t, s, "a", nil)
	clock := time.Date(2026, 9, 10, 12, 30, 0, 0, time.UTC)
	old := now
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = old })
	put := func(ago time.Duration, iface string, p LinkProbe) {
		t.Helper()
		if err := s.RecordLinkProbe(ctx, id, iface, p, clock.Add(-ago)); err != nil {
			t.Fatal(err)
		}
	}
	none := 0
	put(200*24*time.Hour, "ether1", answered(10, 10, 5, 1))
	put(26*time.Hour, "ether1", answered(10, 5, 100, 20))
	put(20*time.Minute, "ether1", answered(10, 8, 20, 2))
	put(15*time.Minute, "ether1", LinkProbe{State: "silent", Sent: &none, Received: &none})
	put(10*time.Minute, "ether1", LinkProbe{State: "unknown"})
	put(5*time.Minute, "ether1", answered(10, 10, 11, 3))
	put(5*time.Minute, "ether2", answered(10, 10, 1, 0))

	near := func(what string, got *float64, want float64) {
		t.Helper()
		if got == nil || math.Abs(*got-want) > 0.001 {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	day, err := s.linkQuality(ctx, id, "ether1", clock.Add(-24*time.Hour))
	if err != nil || day == nil || day.Probes != 3 || day.Silent != 1 {
		t.Fatalf("day: %+v %v", day, err)
	}
	near("loss", day.Loss, 10)          // 2 of 20
	near("delay", day.RTT, 15)          // (8*20 + 10*11) / 18
	near("shortest", day.RTTMin, 10)    // 11 - 1
	near("longest", day.RTTMax, 22)     // 20 + 2
	near("jitter", day.Jitter, 41.0/16) // (7*2 + 9*3) / 16
	week, _ := s.linkQuality(ctx, id, "ether1", clock.Add(-7*24*time.Hour))
	near("a week's loss", week.Loss, 100*7.0/30)
	if q, err := s.linkQuality(ctx, id, "ether9", clock.Add(-7*24*time.Hour)); q != nil || err != nil {
		t.Errorf("never probed: %+v %v", q, err)
	}

	for rng, want := range map[string]int{"24h": 3, "7d": 2, "30d": 2, "1y": 3} {
		pts, err := s.LinkHistory(ctx, root, id, "ether1", rng)
		if err != nil || len(pts) != want {
			t.Errorf("%s: %d points, want %d: %+v %v", rng, len(pts), want, pts, err)
		}
	}
	pts, _ := s.LinkHistory(ctx, root, id, "ether1", "24h")
	if pts[1].Ts != "2026-09-10 12:15:00" || pts[1].Silent != 1 || pts[1].Loss != nil || pts[1].RTT != nil {
		t.Errorf("the silent probe: %+v", pts[1])
	}
	if pts, _ = s.LinkHistory(ctx, root, id, "ether1", "7d"); pts[1].Ts != "2026-09-10 12:00:00" || pts[1].Probes != 3 {
		t.Errorf("this hour: %+v", pts[1])
	}
	if _, err := s.LinkHistory(ctx, root, id, "ether1", "2h"); err == nil {
		t.Error("a range that is none")
	}

	// single probes a week, hours as long as the traffic
	count := func(hourly int) (n int) {
		s.DB.QueryRow("SELECT COUNT(*) FROM uplink_quality WHERE hourly=?", hourly).Scan(&n)
		return
	}
	if err := s.pruneLinkQuality(ctx); err != nil || count(0) != 5 || count(1) != 4 {
		t.Errorf("pruned: %d probes, %d hours %v", count(0), count(1), err)
	}
	clock = clock.Add(300 * 24 * time.Hour)
	if err := s.pruneLinkQuality(ctx); err != nil || count(0) != 0 || count(1) != 3 {
		t.Errorf("pruned later: %d probes, %d hours %v", count(0), count(1), err)
	}
	if err := s.DeleteDevice(ctx, id); err != nil || count(1) != 0 {
		t.Errorf("the deleted device left %d hours: %v", count(1), err)
	}
}

// The alert of an uplink carries the interface's comment.
func TestLinkAlertComment(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id := addDevice(t, s, "a", nil)
	record(t, s, id, Snapshot{Status: "online", Interfaces: []IfaceSnap{{Name: "wan: main", Comment: "Kyivstar", Uplink: true, Running: true}}})
	for _, m := range []string{"uplink-loss:wan: main", "uplink-rtt:gone1", "cpu"} {
		if err := s.SetAlert(ctx, id, m, 20, 10); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.Alerts(ctx)
	if err != nil || len(list) != 3 {
		t.Fatalf("%+v %v", list, err)
	}
	for _, a := range list {
		if (a.Comment != nil) != (a.Metric == "uplink-loss:wan: main") || a.Comment != nil && *a.Comment != "Kyivstar" {
			t.Errorf("%s: %v", a.Metric, a.Comment)
		}
	}
	if name, iface, ok := LinkMetric("uplink-loss:wan: main"); !ok || name != "uplink-loss" || iface != "wan: main" {
		t.Errorf("%s %s %v", name, iface, ok)
	}
	if _, _, ok := LinkMetric("pool:lan"); ok {
		t.Error("a pool taken for an uplink")
	}
}
