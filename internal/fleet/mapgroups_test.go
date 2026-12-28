package fleet

import (
	"context"
	"testing"
	"time"

	"mayak/internal/auth"
)

// Departments (queue 109): counted by what is on the switches, without the
// network when their switch is, and never shared between sites; a site takes
// its departments and its plan with it.
func TestMapGroups(t *testing.T) {
	ctx := context.Background()
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A'), (2, 'B')",
		`INSERT INTO devices (id, name, host, site_id, method, status) VALUES
			(1, 'gw', '10.0.0.1', 1, 'ssh', 'online'), (2, 'sw', '10.0.0.2', 1, 'ssh', 'online'), (3, 'far', '10.9.0.1', 2, 'ssh', 'online')`,
		`INSERT INTO interfaces (device_id, name, type, running) VALUES (1, 'ether2', 'ether', 1), (2, 'ether1', 'ether', 1), (2, 'ether2', 'ether', 1), (3, 'ether1', 'ether', 1)`)
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := s.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(q, err)
		}
	}
	count := func(q string) (n int) {
		t.Helper()
		if err := s.DB.QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(q, err)
		}
		return n
	}
	at := time.Now().UnixMilli()
	for _, h := range []struct {
		device    int
		mac, port string
		online    int
		name      string
	}{{2, "02:00:00:00:00:01", "ether1", 1, "hall-pc1"}, {2, "02:00:00:00:00:02", "ether2", 1, "pc2"}, {2, "02:00:00:00:00:03", "ether2", 0, "hall-old"}, {1, "02:00:00:00:00:04", "ether2", 1, "hall-pc4"}, {3, "02:00:00:00:00:05", "ether1", 1, "hall-far"}} {
		run("INSERT INTO map_hosts (device_id, mac, iface, first_seen, last_seen, online, name) VALUES (?,?,?,?,?,?,?)", h.device, h.mac, h.port, at-3600_000, at-int64(1-h.online)*3600_000, h.online, h.name)
	}
	hall, err := s.SaveMapGroup(ctx, 0, 1, "Hall", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveMapGroup(ctx, 0, 2, "Hall", nil); err != nil {
		t.Fatal("the same name on another site:", err)
	}
	if _, err := s.SaveMapGroup(ctx, 0, 1, "hall", nil); err == nil {
		t.Fatal("two departments of one name on a site")
	}
	site := int64(1)
	want := func(when string, u *auth.User, online, lost, all, rest int) {
		t.Helper()
		groups, err := s.MapGroups(ctx, u, &site, false)
		if err != nil || len(groups) != 2 || groups[0].ID != hall || groups[1].ID != 0 {
			t.Fatal(when, groups, err)
		}
		if g := groups[0]; g.Online != online || g.Lost != lost || g.All != all || groups[1].All != rest {
			t.Fatalf("%s: online %d lost %d all %d, in none %d", when, g.Online, g.Lost, g.All, groups[1].All)
		}
	}
	want("by the name", root, 2, 0, 3, 1)
	run("UPDATE devices SET status='offline' WHERE id=2")
	want("their switch is down", root, 1, 1, 3, 1)
	want("a viewer of the site", &auth.User{ID: 5, Role: "viewer", SiteScope: []int64{1}}, 1, 1, 3, 1)
	if err := s.SayGroup(ctx, 1, 2, "", "", hall); err != nil {
		t.Fatal(err)
	}
	want("all of the switch", root, 1, 2, 4, 0)

	things, err := s.MapThings(ctx, root, &site, false)
	if err != nil {
		t.Fatal(err)
	}
	if names, err := s.MapGroupNames(ctx, things); err != nil || len(names) != 1 || names[0].ID != hall {
		t.Fatal("departments to choose from on one site:", names, err)
	}

	if err := s.SaveMapPlan(ctx, TopologyView(&site, false, false), "image/png", []byte("x"), MapPlan{Width: 100, Height: 50}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteSite(ctx, 1); err == nil || count("SELECT COUNT(*) FROM map_groups WHERE site_id=1")+count("SELECT COUNT(*) FROM map_plans") != 2 {
		t.Fatal("a site with devices keeps all it has:", err)
	}
	run("DELETE FROM devices WHERE site_id=1")
	if _, err := s.DeleteSite(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if n := count("SELECT (SELECT COUNT(*) FROM map_groups WHERE site_id=1) + (SELECT COUNT(*) FROM map_plans)"); n != 0 || count("SELECT COUNT(*) FROM map_groups") != 1 {
		t.Fatal("left after its site:", n)
	}
}
