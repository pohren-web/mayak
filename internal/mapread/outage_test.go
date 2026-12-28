package mapread

// Findings of the independent check of 2026-12-23
// (the review of 2026-12-23): each test failed before.

import (
	"context"
	"testing"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// deadSwitch: the switch has no power, so the core's port to it is down and
// the core has nothing on it any more.
type deadSwitch struct {
	*fake
	dead bool
}

func (d *deadSwitch) ReadConfig(ctx context.Context, t fleet.Target, area string) ([]poller.ConfigTable, error) {
	if d.dead && t.ID == 1 {
		return []poller.ConfigTable{{Name: "Hosts"}}, nil
	}
	return d.fake.ReadConfig(ctx, t, area)
}

// The switch of a department goes down for longer than two rounds.
func TestDepartmentStaysLost(t *testing.T) {
	ctx, s, f := context.Background(), open(t), &fake{}
	u := &auth.User{ID: 1, Role: "superadmin"}
	site := int64(1)
	every := 10 * time.Minute
	f2 := &deadSwitch{fake: f}
	a := service(s, f, every)
	a.Reader = f2
	a.Round(ctx, every, nil)
	if _, err := s.SaveMapGroup(ctx, 0, 1, "Hall", nil); err != nil {
		t.Fatal(err)
	}
	gs, _ := s.MapGroups(ctx, u, &site, false)
	if err := s.SayGroup(ctx, 1, 2, "", "", gs[0].ID); err != nil {
		t.Fatal(err)
	}
	show := func(when string, dead bool) {
		gs, err := s.MapGroups(ctx, u, &site, false)
		if err != nil {
			t.Fatal(err)
		}
		top, err := s.Topology(ctx, u, &site, false, false)
		if err != nil {
			t.Fatal(err)
		}
		node := -1
		for _, n := range top.Nodes {
			if n.DeviceID == 2 {
				node = n.Lost
			}
		}
		if g := gs[0]; dead != (g.Lost > 0) || g.Lost != node || dead == (g.Online > 0) {
			t.Errorf("%s: department %q online %d, lost %d of %d; its switch says %d", when, g.Name, g.Online, g.Lost, g.All, node)
		}
	}
	show("all up", false)
	f.bad, f2.dead = true, true
	if _, err := s.DB.Exec("UPDATE devices SET status='offline' WHERE id=2"); err != nil {
		t.Fatal(err)
	}
	show("just went down", true)
	for i := 1; i <= 3; i++ { // ten minutes pass: everything known is ten minutes older
		if _, err := s.DB.Exec("UPDATE map_hosts SET last_seen=last_seen-600000, first_seen=first_seen-600000, place_at=place_at-600000"); err != nil {
			t.Fatal(err)
		}
		a.mu.Lock()
		for _, r := range a.last {
			r.At -= 600000
		}
		a.mu.Unlock()
		a.Round(ctx, every, nil)
		show("round "+string(rune('0'+i))+" of the outage", true)
	}
}

// The switch was read over SSH, later it is polled over SNMP only.
func TestTurnedToSNMP(t *testing.T) {
	ctx, s, f := context.Background(), open(t), &fake{}
	every := 10 * time.Minute
	a := service(s, f, every)
	a.Round(ctx, every, nil)
	if _, err := s.DB.Exec("UPDATE devices SET method='snmp' WHERE id=2"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		a.mu.Lock()
		for _, r := range a.last {
			r.At -= 600000
		}
		a.mu.Unlock()
		a.Round(ctx, every, nil)
	}
	var sees, reads int
	s.DB.QueryRow("SELECT COUNT(*) FROM map_sees WHERE device_id=2").Scan(&sees)
	s.DB.QueryRow("SELECT COUNT(*) FROM map_reads WHERE device_id=2").Scan(&reads)
	if sees != 0 || reads != 0 {
		t.Errorf("an hour after the switch turned to SNMP: %d rows of what it saw, %d of its reads", sees, reads)
	}
}
