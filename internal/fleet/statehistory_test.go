package fleet

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"mayak/internal/auth"
)

// Queue 72: a date is given only for what really fills up.
func TestRunsOut(t *testing.T) {
	series := func(n int, f func(d float64) float64) [][2]float64 {
		var out [][2]float64
		for i := range n {
			out = append(out, [2]float64{float64(1000 + i), f(float64(i))})
		}
		return out
	}
	week := func(d float64) float64 { // a pool on workdays and at weekends
		if int(d)%7 >= 5 {
			return 20
		}
		return 70
	}
	for name, c := range map[string]struct {
		days [][2]float64
		full float64
		want float64 // day; 0: none
	}{
		"a pool, one percent a day":  {series(30, func(d float64) float64 { return 50 + d }), 100, 1050},
		"with ups and downs":         {series(30, func(d float64) float64 { return 50 + d + 2*math.Sin(d*2) }), 100, 1050},
		"flash memory, going down":   {series(20, func(d float64) float64 { return 4e6 - 1e5*d }), 0, 1040},
		"a week is enough":           {series(7, func(d float64) float64 { return 60 + 2*d }), 100, 1020},
		"six days are not":           {series(6, func(d float64) float64 { return 60 + 2*d }), 100, 0},
		"no change":                  {series(30, func(float64) float64 { return 50 }), 100, 0},
		"it empties":                 {series(30, func(d float64) float64 { return 90 - d }), 100, 0},
		"one jump is no trend":       {series(30, func(d float64) float64 { return 50 + 20*math.Floor(d/15) }), 100, 0},
		"a jump early":               {series(30, func(d float64) float64 { return 50 + 20*math.Min(1, math.Floor(d/5)) }), 100, 0},
		"workdays and weekends":      {series(30, week), 100, 0},
		"years away":                 {series(30, func(d float64) float64 { return 10 + d/20 }), 100, 0},
		"full already":               {series(30, func(d float64) float64 { return math.Min(100, 80+d) }), 100, 0},
		"nothing at all":             {nil, 100, 0},
		"holes in the history count": {append(series(4, func(d float64) float64 { return 50 + d }), [][2]float64{{1010, 60}, {1012, 62}, {1020, 70}}...), 100, 1050},
	} {
		got, ok := runsOut(c.days, c.full)
		if ok != (c.want != 0) || ok && math.Abs(got-c.want) > 2 {
			t.Errorf("%s: %.1f %v, want %.0f", name, got, ok, c.want)
		}
	}
}

// Queue 72: kept by the hour, the worst value of each; not among the sensors
// of the device page. Queue 71: when a tunnel changed is kept over the reads.
func TestFillingAndTunnelTimes(t *testing.T) {
	s := testStore(t)
	ctx, u := context.Background(), &auth.User{Role: "superadmin"}
	id := addDevice(t, s, "r1", nil)
	if _, err := s.DB.Exec("UPDATE devices SET enabled=1 WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	real := now
	t.Cleanup(func() { now = real })
	start := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	poll := func(at time.Time, free int64, used int, up bool) {
		t.Helper()
		now = func() time.Time { return at }
		if ok, err := s.RecordPoll(ctx, Target{ID: id}, Snapshot{Status: "online", Storage: &StorageSnap{Free: free, Total: 1000},
			Pools: []PoolSnap{{Name: "Гости 1", Total: 200, Used: used}}, Tunnels: []TunnelSnap{{ID: "wg-1", Name: "a", Up: up}, {ID: "wg-2", Name: "b"}}}); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	for day := range 10 {
		at := start.AddDate(0, 0, day)
		poll(at, 500-10*int64(day), 100+4*day, true)
		poll(at.Add(5*time.Minute), 505-10*int64(day), 98+4*day, true) // the better one of the hour
	}
	now = func() time.Time { return start.AddDate(0, 0, 10) }
	list, err := s.FillHistory(ctx, u, id, "30d")
	if err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	flash, pool := list[0], list[1]
	if len(flash.Points) != 10 || flash.Points[9].Value != 410 || flash.RunsOut == nil || *flash.RunsOut != "2026-12-21" {
		t.Errorf("flash %+v, runs out %v", flash, flash.RunsOut)
	}
	if pool.Name != "Гости 1" || pool.Points[9].Value != 68 || pool.RunsOut == nil || *pool.RunsOut != "2026-11-26" {
		t.Errorf("pool %+v, runs out %v", pool, pool.RunsOut)
	}
	if err := s.RollupMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	if list, err = s.FillHistory(ctx, u, id, "1y"); err != nil || len(list[0].Points) != 10 || list[0].Points[0].Value != 500 {
		t.Errorf("a year: %+v, %v", list, err)
	}
	if got, err := s.AvailableMetrics(ctx, id); err != nil || slices.ContainsFunc(got, func(m string) bool { return strings.HasPrefix(m, SensorPrefix) }) {
		t.Errorf("offered as sensors: %v, %v", got, err)
	}

	tunnel := func(i int) TunnelSnap {
		t.Helper()
		st, err := s.RouterState(ctx, u, id)
		if err != nil {
			t.Fatal(err)
		}
		return st.Tunnels[i]
	}
	if x := tunnel(0); x.Since != nil || x.LastDown != nil {
		t.Errorf("never seen to change: %+v", x)
	}
	down, up := start.AddDate(0, 0, 11), start.AddDate(0, 0, 12)
	poll(down, 400, 100, false)
	poll(down.Add(time.Hour), 400, 100, false)
	if x := tunnel(0); x.Since == nil || *x.Since != down.UnixMilli() || *x.LastDown != down.UnixMilli() {
		t.Errorf("down: %+v", x)
	}
	poll(up, 400, 100, true)
	if x := tunnel(0); *x.Since != up.UnixMilli() || *x.LastDown != down.UnixMilli() {
		t.Errorf("up again: %+v", x)
	}
	if x := tunnel(1); x.Since != nil || x.LastDown != nil {
		t.Errorf("the other one: %+v", x)
	}
	var events string // queue 209: each change once, and since when it is remembered
	if err := s.DB.QueryRow("SELECT group_concat(first || ':' || up || ':' || at, ' ') FROM (SELECT * FROM tunnel_events WHERE device_id = ? AND tunnel = ? AND at >= ? ORDER BY at)", id, tunnel(0).ID, down.UnixMilli()).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("0:0:%d 0:1:%d", down.UnixMilli(), up.UnixMilli()); events != want {
		t.Errorf("events %q, want %q", events, want)
	}
	// off for a while: it is back, not new, and what was meanwhile is not told as "not lost"
	back := up.Add(2 * time.Hour)
	if _, err := s.DB.Exec("UPDATE router_state SET tunnels = '[]' WHERE device_id = ?", id); err != nil {
		t.Fatal(err)
	}
	poll(back, 400, 100, true)
	var kinds string
	if err := s.DB.QueryRow("SELECT group_concat(first, '') FROM (SELECT first FROM tunnel_events WHERE device_id = ? AND tunnel = ? ORDER BY at)", id, tunnel(0).ID).Scan(&kinds); err != nil || kinds != "1002" {
		t.Errorf("kinds %q, want 1002 (%v)", kinds, err)
	}
	var first int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM tunnel_events WHERE device_id = ? AND first = 1", id).Scan(&first); err != nil || first != 2 {
		t.Errorf("%d tunnels remembered from the first read, want 2 (%v)", first, err)
	}
}

// Queue 71: several devices at once, all or nothing.
func TestWatchFleetTunnels(t *testing.T) {
	s := testStore(t)
	ctx, u := context.Background(), &auth.User{Role: "superadmin"}
	var ids []int64
	for _, n := range []string{"r1", "r2"} {
		id := addDevice(t, s, n, nil)
		if _, err := s.DB.Exec("UPDATE devices SET enabled=1 WHERE id=?", id); err != nil {
			t.Fatal(err)
		}
		if ok, err := s.RecordPoll(ctx, Target{ID: id}, Snapshot{Status: "online", Tunnels: []TunnelSnap{{ID: "wg-1", Name: "a"}, {ID: "wg-2", Name: "b"}}}); err != nil || !ok {
			t.Fatal(ok, err)
		}
		ids = append(ids, id)
	}
	watched := func() (n int) {
		t.Helper()
		list, err := s.FleetTunnels(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range list {
			if x.Watched {
				n++
			}
		}
		return n
	}
	if _, err := s.WatchFleetTunnels(ctx, u, []TunnelRef{{ids[0], "wg-1"}, {ids[1], "wg-9"}}, true); err == nil || watched() != 0 {
		t.Error("one that is not there: nothing may be kept", err, watched())
	}
	all := []TunnelRef{{ids[0], "wg-1"}, {ids[0], "wg-2"}, {ids[1], "wg-1"}}
	if done, err := s.WatchFleetTunnels(ctx, u, all, true); err != nil || len(done) != 2 || watched() != 3 {
		t.Error(done, err, watched())
	}
	if _, err := s.WatchFleetTunnels(ctx, u, all[:1], false); err != nil || watched() != 2 {
		t.Error(err, watched())
	}
	if ok, err := s.RecordPoll(ctx, Target{ID: ids[0]}, Snapshot{Status: "online", Tunnels: []TunnelSnap{}}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	list, _ := s.FleetTunnels(ctx, u)
	if len(list) != 3 || !list[0].Gone || list[0].ID != "wg-2" || !list[0].Watched {
		t.Errorf("a watched one that is gone is still listed: %+v", list)
	}
}
