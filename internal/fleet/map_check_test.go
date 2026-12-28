package fleet

// Findings of the independent check of 2026-12-23
// (the review of 2026-12-23): each test failed before.

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestTunnelOfADeadRouter(t *testing.T) {
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1,'HQ'),(2,'Branch')",
		`INSERT INTO devices (id,name,host,site_id,method,status) VALUES (1,'hq','10.0.0.1',1,'ssh','online'),(2,'br','10.0.1.1',2,'ssh','offline')`,
		`INSERT INTO interfaces (device_id,name,type,running,addresses) VALUES (1,'gre1','gre-tunnel',1,'["10.99.0.1/30"]'),(2,'gre1','gre-tunnel',1,'["10.99.0.2/30"]')`)
	for _, st := range []string{"offline", "auth-failed"} {
		s.DB.Exec("UPDATE devices SET status=? WHERE id=2", st)
		m, err := s.SiteMap(context.Background(), root, false)
		if err != nil {
			t.Fatal(err)
		}
		if up := m.Links[0].Tunnels[0].Up; up != (st == "auth-failed") { // not let in: the other end still tells
			t.Errorf("%s: up %v", st, up)
		}
	}
}

func TestTunnelsOfAHub(t *testing.T) { // a hub of two WireGuard spokes; one spoke's router is dead
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1,'HQ'),(2,'B1'),(3,'B2')",
		`INSERT INTO devices (id,name,host,site_id,method,status) VALUES (1,'hq','10.0.0.1',1,'ssh','online'),(2,'b1','10.0.1.1',2,'ssh','offline'),(3,'b2','10.0.2.1',3,'ssh','online')`,
		`INSERT INTO interfaces (device_id,name,type,running,addresses) VALUES (1,'wg0','wg',1,'["10.99.0.1/24"]'),(2,'wg0','wg',1,'["10.99.0.2/24"]'),(3,'wg0','wg',1,'["10.99.0.3/24"]')`,
		`INSERT INTO router_state (device_id,tunnels,tunnels_at) VALUES
			(1,'[{"id":"a","name":"b1","kind":"wireguard","detail":"wg0","up":false},{"id":"b","name":"b2","kind":"wireguard","detail":"wg0","up":true}]',1),
			(2,'[{"id":"c","name":"hq","kind":"wireguard","detail":"wg0","up":true}]',1),(3,'[{"id":"d","name":"hq","kind":"wireguard","detail":"wg0","up":true}]',1)`)
	m, err := s.SiteMap(context.Background(), root, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range m.Links {
		for _, x := range l.Tunnels {
			if dead := x.AName == "b1" || x.BName == "b1"; x.Up == dead {
				t.Errorf("%s - %s: up %v", x.AName, x.BName, x.Up)
			}
		}
	}
}

func step(s *Store, t *testing.T, at *time.Time, d time.Duration) {
	*at = at.Add(d)
	if err := s.RecordCables(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// The clock was once a day ahead.
func TestClockWasAhead(t *testing.T) {
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1,'A')", factory, factoryPorts)
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return at }
	defer func() { now = time.Now }()
	n := func() (n int) { s.DB.QueryRow("SELECT COUNT(*) FROM map_watch").Scan(&n); return }
	for i := 0; i < 10; i++ {
		step(s, t, &at, time.Minute)
	}
	at = at.AddDate(1, 0, 0) // a wrong clock for a minute
	step(s, t, &at, time.Minute)
	at = at.AddDate(-1, 0, 0)
	for i := 0; i < 60; i++ {
		step(s, t, &at, time.Minute)
	}
	if n() != 1 {
		t.Errorf("an hour after the clock came back: %d rows of map_watch", n())
	}
	at = at.Add(20 * time.Minute) // a restart that took twenty minutes
	for i := 0; i < 120; i++ {
		step(s, t, &at, time.Minute)
	}
	if n() != 2 {
		t.Errorf("two hours after a pause of 20 min: %d rows of map_watch", n())
	}
}

func portsTold(t *testing.T, s *Store) (told []string) {
	t.Helper()
	site := int64(1)
	top, err := s.Topology(context.Background(), nil, &site, false, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range top.Links {
		for _, p := range l.Ports {
			told = append(told, fmt.Sprintf("%s/%s %s/%s down %v", l.A, p.A, l.B, p.B, p.Down))
		}
	}
	return told
}

// A switch that tells no port of its own (by the tables of the other
// only) is moved from ether3 to ether4 of the core.
func TestMovedWithoutAPort(t *testing.T) {
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1,'A')", factory, factoryPorts, "DELETE FROM devices WHERE id IN (1,4)",
		"UPDATE interfaces SET running=0 WHERE device_id=2 AND name='ether4'", "UPDATE devices SET method='snmp' WHERE id=3", "INSERT INTO map_sees (device_id,iface,other_id) VALUES (2,'ether3',3)")
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return at }
	defer func() { now = time.Now }()
	for i := 0; i < 30; i++ {
		step(s, t, &at, time.Minute)
	}
	if got := portsTold(t, s); len(got) != 1 || !strings.Contains(got[0], "ether3") {
		t.Fatalf("before: %q", got)
	}
	for _, q := range []string{"UPDATE interfaces SET running=0 WHERE device_id=2 AND name='ether3'", "UPDATE interfaces SET running=1 WHERE device_id=2 AND name='ether4'", "UPDATE map_sees SET iface='ether4'"} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 60; i++ {
		step(s, t, &at, time.Minute)
	}
	if got := portsTold(t, s); len(got) != 1 || !strings.Contains(got[0], "ether4") || !strings.Contains(got[0], "down false") {
		t.Errorf("an hour after it was moved: %q", got)
	}
}
