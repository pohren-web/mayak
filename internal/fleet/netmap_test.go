package fleet

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"strings"
	"testing"
	"time"

	"mayak/internal/auth"
	"mayak/internal/netmap"
	"mayak/internal/routeros"
)

var root = &auth.User{ID: 1, Role: "superadmin"}

func mapStore(t *testing.T, stmts ...string) *Store {
	t.Helper()
	s := testStore(t)
	for _, q := range stmts {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	return s
}

func cablesOf(t *testing.T, s *Store, site int64) string {
	t.Helper()
	top, err := s.Topology(context.Background(), nil, &site, false, false)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range top.Links {
		for _, p := range l.Ports {
			x := fmt.Sprintf("%s/%s=%s/%s", l.A, p.A, l.B, p.B)
			if p.Standby {
				x += "~"
			}
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

const factory = `INSERT INTO devices (id, name, host, site_id, method, status) VALUES
	(1, 'gw', '10.0.0.1', 1, 'ssh', 'online'), (2, 'core', '10.0.0.2', 1, 'ssh', 'online'), (3, 'swa', '10.0.0.3', 1, 'ssh', 'online'), (4, 'swb', '10.0.0.4', 1, 'ssh', 'online')`

const factoryPorts = `INSERT INTO interfaces (device_id, name, type, mac, speed, tx_bps, rx_bps) VALUES
	(1, 'sfp1', 'ether', 'AA:00:00:00:00:01', '10G', 5, 7), (1, 'sfp2', 'ether', '', '10G', 0, 0), (1, 'ether2', 'ether', '', '1G', 0, 0),
	(2, 'sfp1', 'ether', 'AA:00:00:00:00:02', '10G', 7, 5), (2, 'sfp2', 'ether', '', '10G', 0, 0), (2, 'ether22', 'ether', '', '1G', 0, 0),
	(2, 'ether3', 'ether', '', '1G', 0, 0), (2, 'ether4', 'ether', '', '1G', 0, 0),
	(3, 'ether1', 'ether', 'AA:00:00:00:00:03', '1G', 0, 0), (4, 'ether1', 'ether', 'AA:00:00:00:00:04', '1G', 0, 0);
	UPDATE interfaces SET running = 1`

// Every MikroTik hears all the others through the core: only the cables are
// links, and the lines STP holds back are told apart.
func TestCablesNotEchoes(t *testing.T) {
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A')", factory, factoryPorts,
		`INSERT INTO map_ports (device_id, iface, role) VALUES (1, 'sfp1', 'root-port'), (1, 'sfp2', 'alternate-port'), (1, 'ether2', 'alternate-port')`,
		`INSERT INTO device_neighbors (device_id, interface, mac, identity, platform, found_by, remote_port) VALUES
			(1, 'sfp1', 'AA:00:00:00:00:02', 'core', 'MikroTik', 'cdp,lldp,mndp', 'bridge/sfp1'),
			(1, 'sfp2', 'AA:00:00:00:00:02', 'core', 'MikroTik', 'lldp', 'bridge/sfp2'), (1, 'ether2', 'AA:00:00:00:00:02', 'core', 'MikroTik', 'lldp', 'bridge/ether22'),
			(1, 'sfp1', 'AA:00:00:00:00:03', 'swa', 'MikroTik', 'cdp,mndp', 'bridge/ether1'), (1, 'sfp1', 'AA:00:00:00:00:04', 'swb', 'MikroTik', 'mndp', 'bridge/ether1'),
			(2, 'sfp1', 'AA:00:00:00:00:01', 'gw', 'MikroTik', 'lldp,mndp', 'sfp1'), (2, 'sfp2', 'AA:00:00:00:00:01', 'gw', 'MikroTik', 'lldp', 'sfp2'),
			(2, 'ether22', 'AA:00:00:00:00:01', 'gw', 'MikroTik', 'lldp', 'ether2'),
			(2, 'ether3', 'AA:00:00:00:00:03', 'swa', 'MikroTik', 'lldp,mndp', 'bridge/ether1'), (2, 'ether4', 'AA:00:00:00:00:04', 'swb', 'MikroTik', 'lldp,mndp', 'bridge/ether1'),
			(3, 'ether1', 'AA:00:00:00:00:02', 'core', 'MikroTik', 'lldp,mndp', 'bridge/ether3'), (3, 'ether1', 'AA:00:00:00:00:01', 'gw', 'MikroTik', 'mndp', 'sfp1'),
			(3, 'ether1', 'AA:00:00:00:00:04', 'swb', 'MikroTik', 'mndp', 'bridge/ether1')`)
	want := "d:1/ether2=d:2/ether22~ d:1/sfp1=d:2/sfp1 d:1/sfp2=d:2/sfp2~ d:2/ether3=d:3/ether1 d:2/ether4=d:4/ether1"
	if got := cablesOf(t, s, 1); got != want {
		t.Fatalf("with LLDP:\n%s\nwant\n%s", got, want)
	}
	site := int64(1)
	top, _ := s.Topology(context.Background(), nil, &site, false, false)
	if p := top.Links[0].Ports[1]; p.Speed != "10G" || p.ABps == nil || *p.ABps != 5 || *p.BBps != 7 {
		t.Fatalf("speed and traffic of a cable: %+v", p)
	}

	// RouterOS before 7.7 does not say the protocol: the others' neighbours tell
	if _, err := s.DB.Exec("UPDATE device_neighbors SET found_by = NULL, remote_port = NULL"); err != nil {
		t.Fatal(err)
	}
	if got := cablesOf(t, s, 1); strings.Contains(got, "d:1/sfp1=d:3") || strings.Contains(got, "d:3/ether1=d:4") || !strings.Contains(got, "d:2/ether3=d:3/ether1") {
		t.Fatalf("without the protocol: %s", got)
	}

	// no discovery at all: the bridge tables alone
	for _, q := range []string{"DELETE FROM device_neighbors", `INSERT INTO map_sees (device_id, iface, other_id) VALUES (1,'sfp1',2),(1,'sfp1',3),(1,'sfp1',4),
		(2,'sfp1',1),(2,'ether3',3),(2,'ether4',4),(3,'ether1',1),(3,'ether1',2),(3,'ether1',4),(4,'ether1',1),(4,'ether1',2),(4,'ether1',3)`} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if got := cablesOf(t, s, 1); got != "d:1/sfp1=d:2/sfp1 d:2/ether3=d:3/ether1 d:2/ether4=d:4/ether1" {
		t.Fatalf("by the tables: %s", got)
	}
}

// Three switches on one wire: a switch that says nothing is between them.
func TestHiddenSwitch(t *testing.T) {
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A')", factory, factoryPorts, "DELETE FROM devices WHERE id=1",
		`INSERT INTO device_neighbors (device_id, interface, mac, identity, platform, found_by, remote_port) VALUES
			(2, 'ether3', 'AA:00:00:00:00:03', 'swa', 'MikroTik', 'mndp', 'bridge/ether1'), (2, 'ether3', 'AA:00:00:00:00:04', 'swb', 'MikroTik', 'mndp', 'bridge/ether1'),
			(3, 'ether1', 'AA:00:00:00:00:02', 'core', 'MikroTik', 'mndp', 'bridge/ether3'), (3, 'ether1', 'AA:00:00:00:00:04', 'swb', 'MikroTik', 'mndp', 'bridge/ether1'),
			(4, 'ether1', 'AA:00:00:00:00:02', 'core', 'MikroTik', 'mndp', 'bridge/ether3'), (4, 'ether1', 'AA:00:00:00:00:03', 'swa', 'MikroTik', 'mndp', 'bridge/ether1')`)
	if got := cablesOf(t, s, 1); got != "d:2/ether3=s:2:ether3/ d:3/ether1=s:2:ether3/ d:4/ether1=s:2:ether3/" {
		t.Fatal(got)
	}
}

// Two sites with a router at the same address: a neighbour with it is the
// one of its own site, and one whose MAC address is another's is neither.
func TestSameAddressOtherSite(t *testing.T) {
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A'), (2, 'B')",
		`INSERT INTO devices (id, name, host, site_id, method, status) VALUES (1, 'gwa', '192.0.2.1', 1, 'ssh', 'online'), (2, 'swa', '192.0.2.2', 1, 'ssh', 'online'),
			(3, 'gwb', '192.0.2.3', 2, 'ssh', 'online'), (4, 'swb', '192.0.2.4', 2, 'ssh', 'online')`,
		`INSERT INTO interfaces (device_id, name, type, mac, addresses) VALUES (1, 'br', 'bridge', '', '["192.168.88.1/24"]'), (3, 'br', 'bridge', '', '["192.168.88.1/24"]'),
			(2, 'ether1', 'ether', 'AA:00:00:00:00:02', '[]'), (4, 'ether1', 'ether', 'AA:00:00:00:00:04', '["192.168.88.4/24"]')`,
		`INSERT INTO device_neighbors (device_id, interface, address, mac, identity) VALUES (2, 'ether1', '192.168.88.1', '', 'x'), (4, 'ether1', '192.168.88.1', '', 'x'),
			(1, 'ether9', '192.168.88.4', 'CC:00:00:00:00:01', 'printer')`)
	if got := cablesOf(t, s, 1); got != "d:1/=d:2/ether1 d:1/ether9=n:cc:00:00:00:00:01/" {
		t.Fatal(got)
	}
	if got := cablesOf(t, s, 2); got != "d:3/=d:4/ether1" {
		t.Fatal(got)
	}
}

func TestMapThings(t *testing.T) {
	ctx := context.Background()
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A'), (2, 'B')", factory,
		"INSERT INTO devices (id, name, host, site_id, method, status) VALUES (9, 'other', '10.9.0.1', 2, 'ssh', 'online')",
		`INSERT INTO interfaces (device_id, name, type, comment, running, speed) VALUES (3, 'ether1', 'ether', 'UP: core', 1, '1G'), (3, 'ether2', 'ether', 'PC: anna-pc', 1, '1G'),
			(3, 'ether3', 'ether', 'PRN: laser 10.0.0.71', 1, '100M'), (3, 'ether10', 'ether', '', 1, '1G'), (3, 'ether11', 'ether', 'FREE', 1, '1G'), (3, 'ether12', 'ether', 'FREE: spare', 1, '1G')`)
	pc, prn, m1, m2, free := "00:1B:21:00:00:01", "00:1B:21:00:00:02", "00:1B:21:00:00:03", "00:1B:21:00:00:04", "00:1B:21:00:00:05"
	at := int64(1_000_000_000_000)
	round := func(at int64, fcs string, hosts ...netmap.Host) {
		t.Helper()
		for i := range hosts {
			hosts[i].At = at
		}
		devs := []netmap.Device{{ID: 3, Read: &netmap.Read{At: at, Ports: []routeros.Record{{"interface": "ether1", "role": "root-port"}},
			Ethernet: []routeros.Record{{"name": "ether2", "rx-fcs-error": fcs}}}}, {ID: 4, Read: &netmap.Read{At: at}}}
		if err := s.SaveMap(ctx, devs, hosts, netmap.Sees{3: {2: {"ether1"}}}, at-900_000); err != nil {
			t.Fatal(err)
		}
	}
	all := []netmap.Host{{MAC: pc, DeviceID: 3, Port: "ether2", Name: "boris-pc", Addresses: []string{"10.0.0.50"}}, {MAC: prn, DeviceID: 3, Port: "ether3", Addresses: []string{"10.0.0.87"}},
		{MAC: m1, DeviceID: 3, Port: "ether10"}, {MAC: m2, DeviceID: 3, Port: "ether10"}, {MAC: free, DeviceID: 3, Port: "ether12"}}
	round(at, "100", all...)
	see := func(u *auth.User) map[string]MapPort {
		t.Helper()
		list, err := s.MapThings(ctx, u, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]MapPort{}
		for _, d := range list {
			for _, p := range d.Ports {
				out[fmt.Sprintf("%s/%s", d.Name, p.Port)] = p
			}
		}
		return out
	}
	hints := func(p MapPort) string {
		var out []string
		for _, h := range p.Hints {
			out = append(out, strings.Join(strings.Fields(h.Kind+" "+h.Said+" "+h.Seen), " "))
		}
		return strings.Join(out, "; ")
	}
	got := see(root)
	for port, want := range map[string]string{"ether1": "", "ether2": "other-name anna-pc boris-pc", "ether3": "other-address 10.0.0.71 10.0.0.87", "ether10": "no-label", "ether12": "free-used FREE: spare"} {
		if h := hints(got["swa/"+port]); h != want {
			t.Errorf("%s: %q, want %q", port, h, want)
		}
	}
	if p := got["swa/ether3"]; p.Things[0].Kind != "printer" || p.Things[0].Name != "laser" || !p.Things[0].Online {
		t.Errorf("named by its label: %+v", p.Things[0])
	}
	if p := got["swa/ether10"]; p.Leads != "switch" || p.Sure {
		t.Errorf("two things on a port: %+v", p)
	}

	// errors: from the counter a day ago; a counter set back starts again
	round(at+600_000, "119", all...)
	if p := see(root)["swa/ether2"]; p.FCS != 19 || strings.Contains(hints(p), "errors") {
		t.Errorf("19 errors: %+v", p)
	}
	round(at+1_200_000, "150", all...)
	if p := see(root)["swa/ether2"]; p.FCS != 50 || !strings.Contains(hints(p), "errors 50") {
		t.Errorf("50 errors: %+v", p)
	}
	round(at+1_300_000, "3", all...)
	if p := see(root)["swa/ether2"]; p.FCS != 0 {
		t.Errorf("a counter set back: %+v", p)
	}

	// the computer is moved to another switch, the printer is switched off
	moved := netmap.Host{MAC: pc, DeviceID: 4, Port: "ether5"}
	round(at+4_000_000, "3", moved, all[2], all[3])
	got = see(root)
	if p := got["swb/ether5"]; len(p.Things) != 1 || p.Things[0].FirstSeen != at+4_000_000 || p.Things[0].LastSeen != at+4_000_000 {
		t.Errorf("moved: %+v", p)
	}
	if p := got["swa/ether2"]; len(p.Things) != 0 {
		t.Errorf("still at its old place: %+v", p)
	}
	if x := got["swa/ether3"].Things[0]; x.Online || x.LastSeen != at+1_300_000 || x.FirstSeen != at {
		t.Errorf("switched off: %+v", x)
	}

	// by hand
	if err := s.SetMapName(ctx, 1, pc, MapName{Name: "Boris", Kind: "server"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMapPort(ctx, 3, "ether10", "one"); err != nil {
		t.Fatal(err)
	}
	got = see(root)
	if x := got["swb/ether5"].Things[0]; x.Name != "Boris" || x.Kind != "server" || !x.ByHand {
		t.Errorf("named by hand: %+v", x)
	}
	if p := got["swa/ether10"]; p.Leads != "one" || !p.Sure {
		t.Errorf("a port by hand: %+v", p)
	}

	// another site's user sees none of it, neither things nor numbers
	b := &auth.User{ID: 9, Role: "operator", SiteScope: []int64{2}}
	if list, _ := s.MapThings(ctx, b, nil, false); len(list) != 1 || list[0].DeviceID != 9 || len(list[0].Ports) != 0 {
		t.Errorf("a user of site B sees %+v", list)
	}
	site := int64(1)
	top, _ := s.Topology(ctx, nil, &site, false, false)
	for _, n := range top.Nodes {
		if want := map[int64]int{3: 2, 4: 1}[n.DeviceID]; n.Clients != want {
			t.Errorf("%s: %d connected, want %d", n.Name, n.Clients, want)
		}
	}

	// kept as long as said, and off means nothing is connected now
	if err := s.PruneMap(ctx, at+2_000_000); err != nil {
		t.Fatal(err)
	}
	if err := s.MapOff(ctx); err != nil {
		t.Fatal(err)
	}
	n, on := 0, 0
	_ = s.DB.QueryRow("SELECT COUNT(*), SUM(online) FROM map_hosts").Scan(&n, &on)
	if n != 3 || on != 0 {
		t.Errorf("%d things left, %d of them connected", n, on)
	}
}

func TestMapHostsBounded(t *testing.T) {
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A')", factory)
	devs := []netmap.Device{{ID: 3, Read: &netmap.Read{At: 1}}}
	for round := range 2 {
		var hosts []netmap.Host
		for i := range maxMapHosts - 1000 {
			hosts = append(hosts, netmap.Host{MAC: fmt.Sprintf("00:1B:%02X:00:%02X:%02X", round, i>>8, i&255), DeviceID: 3, Port: "ether1", At: int64(round + 1)})
		}
		if err := s.SaveMap(context.Background(), devs, hosts, nil, 0); err != nil {
			t.Fatal(err)
		}
	}
	old, all := 0, 0
	_ = s.DB.QueryRow("SELECT COUNT(*), SUM(last_seen = 1) FROM map_hosts").Scan(&all, &old)
	if all != maxMapHosts || old != 1000 {
		t.Fatalf("%d kept, %d of them old", all, old)
	}
}

func TestSiteMap(t *testing.T) {
	ctx := context.Background()
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'HQ'), (2, 'B'), (3, 'C')",
		`INSERT INTO devices (id, name, host, site_id, method, status, enabled) VALUES (1, 'hq', '192.0.2.1', 1, 'ssh', 'online', 1), (2, 'b', '192.0.2.2', 2, 'ssh', 'offline', 1), (3, 'c', '192.0.2.3', 3, 'ssh', 'online', 1)`,
		`INSERT INTO interfaces (device_id, name, type, running, addresses) VALUES (1, 'wg-hub', 'wg', 1, '["10.99.0.1/24"]'), (2, 'wg-hq', 'wg', 1, '["10.99.0.2/24"]'), (3, 'wg-hq', 'wg', 1, '["10.99.0.3/24"]'),
			(1, 'br', 'bridge', 1, '["192.168.88.1/24"]'), (2, 'br', 'bridge', 1, '["192.168.88.2/24"]'), (3, 'gre1', 'gre-tunnel', 1, '["10.50.0.1/30"]')`,
		`INSERT INTO router_state (device_id, tunnels, tunnels_at) VALUES
			(1, '[{"id":"a","kind":"wireguard","name":"b","detail":"wg-hub","up":true},{"id":"b","kind":"wireguard","name":"c","detail":"wg-hub","up":false},{"id":"i","kind":"ipsec","name":"to-c","detail":"10.1.0.0/16 → 10.3.0.0/16","up":true}]', 1),
			(2, '[{"id":"c","kind":"wireguard","name":"hq","detail":"wg-hq","up":true},{"id":"x","kind":"ipsec","name":"elsewhere","detail":"10.2.0.0/16 → 172.16.0.0/16","up":true}]', 1),
			(3, '[{"id":"d","kind":"wireguard","name":"hq","detail":"wg-hq","up":false},{"id":"j","kind":"ipsec","name":"to-hq","detail":"10.3.0.0/16 → 10.1.0.0/16","up":true}]', 1)`)
	m, err := s.SiteMap(ctx, root, false)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range m.Links {
		for _, x := range l.Tunnels {
			got = append(got, fmt.Sprintf("%d-%d %s %s/%s %v", l.A, l.B, x.Kind, x.APort, x.BPort, x.Up))
		}
	}
	if want := "1-2 wireguard wg-hub/wg-hq true; 1-3 ipsec to-c/to-hq true; 1-3 wireguard wg-hub/wg-hq false"; strings.Join(got, "; ") != want {
		t.Fatalf("%s\nwant %s", strings.Join(got, "; "), want)
	}
	for _, n := range m.Sites {
		if want := map[int64][2]int{1: {0, 0}, 2: {1, 1}, 3: {0, 1}}[n.ID]; [2]int{n.Down, n.Loose} != want {
			t.Errorf("site %s: %d down, %d loose, want %v", n.Name, n.Down, n.Loose, want)
		}
	}
	m, _ = s.SiteMap(ctx, &auth.User{ID: 9, Role: "viewer", SiteScope: []int64{2}}, false)
	if len(m.Sites) != 1 || len(m.Links) != 0 {
		t.Fatalf("a user of one site: %+v", m)
	}
}

// Queue 209: what happened to a tunnel, told once though both ends saw it; the
// arranged map is shown to everybody, only as far as they see the sites.
func TestSiteMapHistoryAndLayout(t *testing.T) {
	ctx := context.Background()
	day := time.Now().Add(-24 * time.Hour).UnixMilli()
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'HQ'), (2, 'B'), (3, 'C')",
		`INSERT INTO devices (id, name, host, site_id, method, status, enabled) VALUES (1, 'hq', '192.0.2.1', 1, 'ssh', 'online', 1), (2, 'b', '192.0.2.2', 2, 'ssh', 'online', 1), (3, 'c', '192.0.2.3', 3, 'ssh', 'online', 1)`,
		`INSERT INTO interfaces (device_id, name, type, running, addresses) VALUES (1, 'wg-hub', 'wg', 1, '["10.99.0.1/24"]'), (2, 'wg-hq', 'wg', 1, '["10.99.0.2/24"]'), (1, 'gre-c', 'gre-tunnel', 1, '["10.50.0.1/30"]'), (3, 'gre-hq', 'gre-tunnel', 1, '["10.50.0.2/30"]')`,
		`INSERT INTO router_state (device_id, tunnels, tunnels_at) VALUES
			(1, '[{"id":"a","kind":"wireguard","name":"b","detail":"wg-hub","up":true},{"id":"b","kind":"wireguard","name":"phone","detail":"wg-hub","up":true}]', 1),
			(2, '[{"id":"c","kind":"wireguard","name":"hq","detail":"wg-hq","up":true}]', 1)`,
		fmt.Sprintf(`INSERT INTO tunnel_events (device_id, tunnel, at, up, first) VALUES (1, 'a', %[1]d - 9000, 1, 1), (1, 'a', %[1]d, 0, 0), (1, 'b', %[1]d, 0, 0), (1, 'b', %[1]d + 1, 1, 0), (1, 'b', %[1]d + 2, 0, 0),
			(2, 'c', 5, 1, 1), (2, 'c', 6, 0, 0), (2, 'c', %[1]d + 10, 0, 0), (2, 'c', %[1]d + 70000, 1, 0)`, day))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	m, err := s.SiteMap(ctx, root, true)
	must(err)
	if len(m.Links) != 2 {
		t.Fatalf("%+v", m.Links)
	}
	wg, gre := m.Links[0].Tunnels[0], m.Links[1].Tunnels[0]
	if len(wg.Was) != 2 || !wg.Was[0].Up || wg.Was[1] != (TunnelWas{At: day + 10}) || wg.Lost != 1 || wg.APeers != 2 || wg.BPeers != 1 {
		t.Errorf("of the end that saw more, the last 30 days, the latest first: %+v", wg)
	}
	if wg.WasFrom == nil || *wg.WasFrom < day-31*86400000 || *wg.WasFrom > day {
		t.Errorf("remembered since: %v", wg.WasFrom)
	}
	if gre.WasFrom != nil || len(gre.Was) != 0 || gre.APeers != 1 {
		t.Errorf("no router tells the state of a GRE tunnel: %+v", gre)
	}
	must(s.PruneTunnelEvents(ctx))
	var left int
	must(s.DB.QueryRow("SELECT COUNT(*) FROM tunnel_events WHERE device_id = 2").Scan(&left))
	if left != 3 {
		t.Errorf("%d rows, want the first and the two of yesterday", left)
	}

	must(s.SaveTopologyLayout(ctx, SitesView(true), map[string]TopoPos{"site:1": {X: 5, Y: 6}, "site:3": {X: 7, Y: 8}}))
	must(s.SaveTopologyShown(ctx, SitesView(false), TopoShown{Root: "site:3"}))
	if m, err = s.SiteMap(ctx, root, true); err != nil || len(m.Layout) != 2 || m.Root != "site:3" {
		t.Errorf("%+v %q, %v", m.Layout, m.Root, err)
	}
	if m, err = s.SiteMap(ctx, root, false); err != nil || len(m.Layout) != 0 || m.Root != "site:3" {
		t.Errorf("the other direction has places of its own: %+v %q, %v", m.Layout, m.Root, err)
	}
	if m, err = s.SiteMap(ctx, &auth.User{ID: 9, Role: "viewer", SiteScope: []int64{1, 2}}, true); err != nil || len(m.Layout) != 1 || m.Root != "" {
		t.Errorf("a site not seen is told of: %+v %q, %v", m.Layout, m.Root, err)
	}
	if _, err := s.DB.Exec("DELETE FROM devices WHERE site_id = 3"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteSite(ctx, 3); err != nil {
		t.Fatal(err)
	}
	must(s.DB.QueryRow("SELECT (SELECT COUNT(*) FROM topology_layout WHERE node = 'site:3') + (SELECT COUNT(*) FROM topology_shown WHERE view = 'sites')").Scan(&left))
	if left != 0 {
		t.Error("a deleted site leaves its place to the next one with its number")
	}
}

// The tests below: found by the independent check of the map (2026-12-23).

func portOf(t *testing.T, s *Store, dev int64, port string) MapPort {
	t.Helper()
	list, err := s.MapThings(context.Background(), root, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range list {
		for _, p := range d.Ports {
			if d.DeviceID == dev && p.Port == port {
				return p
			}
		}
	}
	return MapPort{}
}

func TestLabelsAndChangedThings(t *testing.T) {
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A')", factory, `INSERT INTO interfaces (device_id, name, type, comment, running, speed) VALUES
		(3,'ether2','ether','TEL: reception + pc2',1,'1G'), (3,'ether3','ether','PC: anna-pc',1,'1G'), (3,'ether4','ether','PRN: laser',1,'1G')`)
	save := func(at int64, hosts ...netmap.Host) {
		for i := range hosts {
			hosts[i].At, hosts[i].DeviceID = at, 3
		}
		if err := s.SaveMap(context.Background(), []netmap.Device{{ID: 3, Read: &netmap.Read{At: at}}}, hosts, nil, at-900_000); err != nil {
			t.Fatal(err)
		}
	}
	tel, pc := netmap.Host{MAC: "00:1B:21:00:00:01", Port: "ether2"}, netmap.Host{MAC: "00:1B:21:00:00:02", Port: "ether2", Name: "pc2", Class: "MSFT 5.0"}
	save(1e12, tel, pc, netmap.Host{MAC: "00:1B:21:00:00:03", Port: "ether3", Name: "anna-pc"}, netmap.Host{MAC: "00:1B:21:00:00:05", Port: "ether4"})
	if p := portOf(t, s, 3, "ether2"); p.Leads != "phone" || p.Things[0].Kind != "phone" || p.Things[0].Name != "reception" || p.Things[1].Kind != "pc" {
		t.Errorf("a phone with a computer behind it: %+v", p)
	}
	if p := portOf(t, s, 3, "ether3"); len(p.Hints) != 0 {
		t.Errorf("the right computer: %+v", p.Hints)
	}
	// others are there now, what was there before is remembered
	save(1e12+1e7, tel, pc, netmap.Host{MAC: "00:1B:21:00:00:04", Port: "ether3", Name: "boris-pc"}, netmap.Host{MAC: "00:1B:21:00:00:06", Port: "ether4"})
	if p := portOf(t, s, 3, "ether3"); len(p.Things) != 2 || len(p.Hints) != 1 || p.Hints[0].Kind != "other-name" {
		t.Errorf("another computer: %+v", p)
	}
	if p := portOf(t, s, 3, "ether4"); len(p.Things) != 2 || p.Things[0].Kind != "printer" || p.Things[0].Name != "laser" {
		t.Errorf("another printer: %+v", p)
	}
}

func TestSaveMapKeepsPlaces(t *testing.T) {
	ctx := context.Background()
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A')", factory)
	const phone, pc, round = "3E:00:00:00:00:01", "00:1B:21:00:00:01", int64(600_000)
	where := func(m string) string {
		t.Helper()
		var out []string
		rows, err := s.DB.Query("SELECT device_id || '/' || iface || ' ' || online FROM map_hosts WHERE mac = ? ORDER BY device_id", m)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var x string
			if err := rows.Scan(&x); err != nil {
				t.Fatal(err)
			}
			out = append(out, x)
		}
		return strings.Join(out, ", ")
	}
	at := int64(1e12)
	save := func(devs []netmap.Device, hosts ...netmap.Host) {
		t.Helper()
		for i := range hosts {
			hosts[i].At = at
		}
		if err := s.SaveMap(ctx, devs, hosts, nil, at-round*3/2); err != nil {
			t.Fatal(err)
		}
		at += round
	}
	read := func() *netmap.Read { return &netmap.Read{At: at} }
	both := func() []netmap.Device {
		return []netmap.Device{{ID: 2, Read: read()}, {ID: 3, Read: read()}, {ID: 4, Read: read()}}
	}
	save(both(), netmap.Host{MAC: phone, DeviceID: 4, Port: "wifi1", Wifi: true}, netmap.Host{MAC: pc, DeviceID: 3, Port: "ether5"})
	// the phone left; the switch still has it, on the port of the access point
	save(both(), netmap.Host{MAC: phone, DeviceID: 3, Port: "ether9", Behind: []int64{4}, NearAP: true}, netmap.Host{MAC: pc, DeviceID: 3, Port: "ether5"})
	if got := where(phone); got != "4/wifi1 1" {
		t.Errorf("a phone off the air: %s", got)
	}
	save(both(), netmap.Host{MAC: pc, DeviceID: 3, Port: "ether5"})
	if got := where(phone); got != "4/wifi1 0" {
		t.Errorf("a phone gone: %s", got)
	}
	// its switch gave no table (a restart of Mayak in between): it stays there
	unread := []netmap.Device{{ID: 2, Read: read()}, {ID: 3}, {ID: 4, Read: read()}}
	save(unread, netmap.Host{MAC: pc, DeviceID: 2, Port: "ether3", Behind: []int64{3}})
	if got := where(pc); got != "3/ether5 1" {
		t.Errorf("its switch was not read: %s", got)
	}
	save(unread, netmap.Host{MAC: pc, DeviceID: 2, Port: "ether8"})
	if got := where(pc); got != "2/ether8 1" {
		t.Errorf("moved elsewhere: %s", got)
	}
	// a quiet computer (seen on a real site 2026-12-23): its switch, read as
	// well, forgot it before the one above did
	up := netmap.Host{MAC: pc, DeviceID: 2, Port: "ether3", Behind: []int64{3}}
	save(both(), netmap.Host{MAC: pc, DeviceID: 3, Port: "ether5"})
	for i := 0; i < 144; i++ { // a day
		save(both(), up)
		if got := where(pc); got != "3/ether5 1" {
			t.Fatalf("forgotten by its switch, round %d: %s", i, got)
		}
	}
	save(both(), up)
	if got := where(pc); got != "2/ether3 1" {
		t.Errorf("not on its port for a day: %s", got)
	}
	save(both(), netmap.Host{MAC: pc, DeviceID: 3, Port: "ether6"})
	if got := where(pc); got != "3/ether6 1" {
		t.Errorf("back at the switch: %s", got)
	}
	// on a port of the switch above that does not lead there: moved at once
	save(both(), netmap.Host{MAC: pc, DeviceID: 2, Port: "ether8"})
	if got := where(pc); got != "2/ether8 1" {
		t.Errorf("moved to the switch above: %s", got)
	}
}

func TestSaveMapRoles(t *testing.T) {
	ctx := context.Background()
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A')", factory)
	role := func() (r string) {
		_ = s.DB.QueryRow("SELECT COALESCE(role, '') FROM map_ports WHERE device_id = 1 AND iface = 'sfp2'").Scan(&r)
		return r
	}
	save := func(d netmap.Device) {
		t.Helper()
		if err := s.SaveMap(ctx, []netmap.Device{d}, nil, netmap.Sees{1: {2: {"sfp1"}}}, 0); err != nil {
			t.Fatal(err)
		}
	}
	port := func(r string) []routeros.Record { return []routeros.Record{{"interface": "sfp2", "role": r}} }
	save(netmap.Device{ID: 1, Read: &netmap.Read{At: 1, Ports: port("alternate-port")}})
	save(netmap.Device{ID: 1, Read: &netmap.Read{At: 2, Ports: port(""), NoRoles: true}}) // the monitor failed
	save(netmap.Device{ID: 1, Read: &netmap.Read{At: 3, NoRoles: true}})                  // the ports were not read
	if role() != "alternate-port" {
		t.Errorf("not read is not gone: %q", role())
	}
	save(netmap.Device{ID: 1, Read: &netmap.Read{At: 4, Ports: port("designated-port")}})
	if role() != "designated-port" {
		t.Errorf("read again: %q", role())
	}
	save(netmap.Device{ID: 1, Left: true})
	var sees int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM map_sees").Scan(&sees); err != nil || sees != 0 || role() != "" {
		t.Errorf("tagged no-map: role %q, sees %d, %v", role(), sees, err)
	}
}

// swb (4) tells nothing of itself and the core gives no tables: behind the
// core or on its wire, nobody knows; and a neighbour on a VLAN is no cable.
func TestNoCableByGuess(t *testing.T) {
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A')", factory, factoryPorts,
		"INSERT INTO interfaces (device_id, name, type) VALUES (1, 'vlan10', 'vlan')",
		`INSERT INTO device_neighbors (device_id, interface, mac, identity, platform, found_by, remote_port) VALUES
			(1,'sfp1','AA:00:00:00:00:02','core','MikroTik','lldp,mndp','bridge/sfp1'), (2,'sfp1','AA:00:00:00:00:01','gw','MikroTik','lldp,mndp','sfp1'),
			(1,'vlan10','AA:00:00:00:00:02','core','MikroTik','cdp,mndp','vlan10'), (1,'vlan10','AA:00:00:00:00:03','swa','MikroTik','cdp,mndp','vlan10'),
			(2,'ether3','AA:00:00:00:00:03','swa','MikroTik','lldp,mndp','bridge/ether1'), (3,'ether1','AA:00:00:00:00:02','core','MikroTik','lldp,mndp','bridge/ether3')`,
		"INSERT INTO map_sees (device_id, iface, other_id) VALUES (1,'sfp1',2),(1,'sfp1',3),(1,'sfp1',4),(3,'ether1',1),(3,'ether1',2),(3,'ether1',4)")
	if got := cablesOf(t, s, 1); got != "d:1/sfp1=d:2/sfp1 d:2/ether3=d:3/ether1" {
		t.Errorf("core not read: %s", got)
	}
	if _, err := s.DB.Exec("INSERT INTO map_sees (device_id, iface, other_id) VALUES (2,'sfp1',1),(2,'ether3',3),(2,'ether4',4)"); err != nil {
		t.Fatal(err)
	}
	if got := cablesOf(t, s, 1); got != "d:1/sfp1=d:2/sfp1 d:2/ether3=d:3/ether1 d:2/ether4=d:4/" {
		t.Errorf("core read: %s", got)
	}
}

func TestViewerSeesNoPeople(t *testing.T) {
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A')", factory, factoryPorts,
		`INSERT INTO device_neighbors (device_id, interface, address, mac, identity, platform, found_by, caps) VALUES
			(3,'ether7','10.0.0.77','00:1B:21:00:00:77','laptop-1','','lldp','station-only'), (3,'ether8','10.0.0.78','00:1B:21:00:00:78','phone-1','','lldp','bridge,telephone'),
			(3,'ether9','10.0.0.79','00:1B:21:00:00:79','other-switch','','lldp','bridge')`)
	site := int64(1)
	for role, want := range map[string]string{"viewer": "other-switch", "operator": "laptop-1 other-switch phone-1"} {
		top, err := s.Topology(context.Background(), &auth.User{ID: 5, Role: role, SiteScope: []int64{1}}, &site, false, false)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, n := range top.Nodes {
			if !n.Managed {
				got = append(got, n.Name)
			}
		}
		sort.Strings(got)
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %v", role, got)
		}
	}
}

func TestSiteMapNoFalseTunnels(t *testing.T) {
	ipsec := func(id int, from, to string) string {
		return fmt.Sprintf(`(%d,'[{"id":"a","kind":"ipsec","name":"p","detail":"192.168.%s.0/24 → 192.168.%s.0/24","up":true}]',1)`, id, from, to)
	}
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1,'K1 office'),(2,'K1 shop'),(3,'K2 office'),(4,'K2 shop')",
		`INSERT INTO devices (id,name,host,site_id,method,status) VALUES (1,'a','192.0.2.1',1,'ssh','online'),(2,'b','192.0.2.2',4,'ssh','online'),(3,'c','192.0.2.3',3,'ssh','online'),(4,'d','192.0.2.4',2,'ssh','online')`,
		`INSERT INTO interfaces (device_id,name,type,running,addresses) VALUES (1,'wg1','wg',1,'["10.99.0.1/30","fd00:99::1/64"]'),(4,'wg1','wg',1,'["10.99.0.2/30","fd00:99::2/64"]')`,
		"INSERT INTO router_state (device_id,tunnels,tunnels_at) VALUES "+ipsec(1, "1", "2")+","+ipsec(2, "2", "1")+","+ipsec(3, "1", "2")+","+ipsec(4, "2", "1"))
	m, err := s.SiteMap(context.Background(), root, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Links) != 1 || len(m.Links[0].Tunnels) != 1 || m.Links[0].A != 1 || m.Links[0].B != 2 || m.Links[0].Tunnels[0].Kind == "ipsec" {
		t.Errorf("two customers with the same networks, a tunnel with two addresses: %+v", m.Links)
	}
}

// Seen on a real site (2026-12-23): /caps-man names no identities, only the
// address of two of the points; the names of its interfaces hold them.
func TestMapDevicesKnowsThePoints(t *testing.T) {
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A'), (2, 'B')",
		`INSERT INTO devices (id, name, host, site_id, method, status, role, identity, wifi) VALUES
			(1,'gw','10.0.0.1',1,'ssh','online','router','a-gw','{"caps":[{"address":"10.0.0.2"},{"address":"AA:00:00:00:00:03"}]}'),
			(2,'ap1','10.0.0.2',1,'ssh','online','ap','a-gw-CAP-hall',NULL), (3,'ap2','10.0.0.3',1,'ssh','online','ap','a-gw-CAP-yard',NULL),
			(4,'ap3','10.0.1.3',2,'ssh','online','ap','b-CAP',NULL), (5,'plain','10.0.0.5',1,'ssh','online','router','plain',NULL)`,
		`INSERT INTO device_neighbors (device_id, interface, mac, identity, platform, found_by, caps) VALUES (5,'ether1','00:1B:21:00:00:01','','','lldp','bridge,router'), (5,'ether2','00:1B:21:00:00:02','fw','','lldp','router'),
			(5,'ether3','00:1B:21:00:00:03','','','lldp','bridge,wlan-ap,router,telephone'), (5,'ether4','00:1B:21:00:00:04','','GRP2602G','lldp','bridge,telephone')`)
	by, _, err := s.MapDevices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range by[1] {
		if want := map[string]int64{"a-gw-CAP-hall": 2, "a-gw-CAP-yard": 3}; d.ID == 1 && !maps.Equal(d.CAPs, want) {
			t.Errorf("the points of the manager: %v", d.CAPs)
		}
		if d.ID == 5 && (d.CAPs != nil || d.Neighbors[0].Caps != "" || d.Neighbors[1].Caps != "router" || d.Neighbors[2].Caps != "" || d.Neighbors[3].Caps != "bridge,telephone") {
			t.Errorf("a router without points, a computer that says router: %+v", d)
		}
	}
	site := int64(1)
	top, err := s.Topology(context.Background(), root, &site, false, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range top.Nodes {
		if !n.Managed && n.Endpoint != (n.Name != "fw") {
			t.Errorf("%s: endpoint %v", n.Name, n.Endpoint)
		}
	}
}

// Seen on a real site (2026-12-23): the comment of a trunk names the switch
// at its other end, "NET:" is not always a switch.
func TestWhatALabelledPortLeadsTo(t *testing.T) {
	online := func(names ...string) (out []MapThing) {
		for i, n := range names {
			mac := fmt.Sprintf("00:1B:21:00:00:%02X", i+1)
			if n == "" {
				mac = fmt.Sprintf("3E:00:00:00:00:%02X", i+1) // a phone's made-up address
			}
			out = append(out, MapThing{MAC: mac, Host: n, Online: true})
		}
		return out
	}
	for _, c := range []struct {
		comment string
		here    bool
		things  []MapThing
		want    string
	}{
		{"SW: sw-hall", true, online("x1"), " false x1"},
		{"SW: sw-hall", true, online("x1", "x2"), " false x1"},
		{"SW: sw-hall", false, online("x1"), "switch true x1"},
		{"AP: ap-hall", false, online("x1"), "ap true x1"},
		{"NET: siren", false, online("CH1"), " false CH1"},
		{"NET: bridge - guests", false, online("", "", "", "x4"), "ap false "},
		{"NET: unmanaged sw - desk", false, online("x1"), "switch true x1"},
		{"NET: unmanaged sw - desk", true, online("x1"), "switch true x1"},
	} {
		p := MapPort{Comment: c.comment, Things: c.things}
		p.judge(nil, c.here)
		if got := fmt.Sprintf("%s %v %s", p.Leads, p.Sure, p.Things[0].Name); got != c.want {
			t.Errorf("%q, a device there %v: %q, want %q", c.comment, c.here, got, c.want)
		}
	}
	p := MapPort{Comment: "SW: sw-hall", Things: []MapThing{{MAC: "00:1B:21:00:00:01", Online: true}}}
	if p.judge(nil, true); p.Things[0].Name != "" {
		t.Errorf("a thing got the name of the switch: %+v", p.Things[0])
	}
}
