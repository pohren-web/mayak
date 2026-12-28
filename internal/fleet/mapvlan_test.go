package fleet

import (
	"context"
	"fmt"
	"strings"

	"testing"
)

// ports, tree: a site like the one of 2026-12-24 whose switches all have
// their address in a management VLAN: 1 gw, 2 root switch, 3 and 4 on it,
// 5 on it as well, 6 and 7 behind 5.
var vlanTree = [][4]any{{1, "ether2", 2, "ether24"}, {2, "ether1", 3, "ether17"}, {2, "ether23", 4, "ether24"}, {2, "ether11", 5, "ether9"}, {5, "ether11", 6, "ether10"}, {5, "ether15", 7, "ether2"}}

const vlanTreeCables = "d:1/ether2=d:2/ether24 d:2/ether11=d:5/ether9 d:2/ether1=d:3/ether17 d:2/ether23=d:4/ether24 d:5/ether11=d:6/ether10 d:5/ether15=d:7/ether2"

// toward: the port of a that leads to b.
func toward(a, b, from int) string {
	for _, c := range vlanTree {
		x, y, there, back := c[0].(int), c[2].(int), c[1].(string), c[3].(string)
		if y == a {
			x, y, there, back = y, x, back, there
		}
		if x == a && y != from && (y == b || toward(y, b, a) != "") {
			return there
		}
	}
	return ""
}

// vlanSite: echoes - the far ones are heard on the ports as well; tables: the
// bridge tables of these devices were read.
func vlanSite(t *testing.T, vlan, echoes bool, tables ...int) *Store {
	t.Helper()
	s := mapStore(t, "INSERT INTO sites (id, name) VALUES (1, 'A')")
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := s.DB.Exec(q, args...); err != nil {
			t.Fatal(q, err)
		}
	}
	mac := func(id int) string { return fmt.Sprintf("AA:00:00:00:00:%02X", id) }
	for id := 1; id <= 7; id++ {
		run("INSERT INTO devices (id, name, host, site_id, method, status) VALUES (?,?,?,1,'ssh','online')", id, fmt.Sprintf("sw%d", id), fmt.Sprintf("10.0.0.%d", id))
		for p := 1; p <= 24; p++ {
			m := ""
			if p == 1 {
				m = mac(id)
			}
			run("INSERT INTO interfaces (device_id, name, type, mac, speed, running) VALUES (?,?,'ether',?,'1G',1)", id, fmt.Sprintf("ether%d", p), m)
		}
		run("INSERT INTO interfaces (device_id, name, type, mac, running) VALUES (?,'vlan10-mgmt','vlan',?,1)", id, mac(id))
	}
	hear := func(a, b int, iface, by, remote string) {
		run("INSERT INTO device_neighbors (device_id, interface, mac, identity, platform, found_by, remote_port) VALUES (?,?,?,?,'MikroTik',?,?)", a, iface, mac(b), fmt.Sprintf("sw%d", b), by, remote)
	}
	for a := 1; a <= 7; a++ {
		for b := 1; b <= 7; b++ {
			if a == b {
				continue
			}
			port, back := toward(a, b, 0), toward(b, a, 0)
			near := false
			for _, c := range vlanTree {
				near = near || c[0] == a && c[2] == b || c[0] == b && c[2] == a
			}
			if near {
				hear(a, b, port, "cdp,lldp,mndp", "bridge/"+back)
			} else if echoes {
				hear(a, b, port, "cdp,mndp", "")
			}
			if vlan {
				hear(a, b, "vlan10-mgmt", "cdp,mndp", "vlan10-mgmt")
			}
			for _, x := range tables {
				if x == a {
					run("INSERT INTO map_sees (device_id, iface, other_id) VALUES (?,?,?)", a, port, b)
				}
			}
		}
	}
	return s
}

// Seen on a real site (2026-12-24): once the switches had their addresses in
// a VLAN of its own, each heard all the others on that VLAN and the map put
// one unmanaged switch between all of them. A VLAN is no port.
func TestManagementVLANIsNoPort(t *testing.T) {
	all := []int{1, 2, 3, 4, 5, 6, 7}
	for _, vlan := range []bool{false, true} {
		for _, echoes := range []bool{false, true} {
			for _, tables := range [][]int{all, nil, {2}, {3, 6}} {
				if got := cablesOf(t, vlanSite(t, vlan, echoes, tables...), 1); got != vlanTreeCables {
					t.Errorf("vlan %v, echoes %v, tables of %v:\n got %s\nwant %s", vlan, echoes, tables, got, vlanTreeCables)
				}
			}
		}
	}
}

// The unmanaged switches that are there: a port whose comment names one, or
// of which people said so.
func TestSwitchesOfPorts(t *testing.T) {
	ctx, site := context.Background(), int64(1)
	s := vlanSite(t, true, true, 1, 2, 3, 4, 5, 6, 7)
	for _, q := range []string{
		`UPDATE interfaces SET comment = 'NET: unmanaged sw - guard room, TEL 555 + PC x' WHERE device_id = 2 AND name = 'ether15'`,
		`UPDATE interfaces SET comment = 'SW: sw-kassa 10.0.9.9' WHERE device_id = 2 AND name = 'ether17'`,
		`UPDATE interfaces SET comment = 'TEL: 551 + 552 + PC: help' WHERE device_id = 2 AND name = 'ether21'`,
		`UPDATE interfaces SET comment = 'NET: unmanaged sw - empty', running = 0 WHERE device_id = 2 AND name = 'ether19'`,
		`UPDATE interfaces SET comment = 'SW: sw3' WHERE device_id = 2 AND name = 'ether1'`,
		`UPDATE interfaces SET comment = 'SW: sw7 spare' WHERE device_id = 3 AND name = 'ether5'`,
		`UPDATE interfaces SET comment = 'SW: other name 10.0.0.6' WHERE device_id = 3 AND name = 'ether6'`,
		`UPDATE interfaces SET comment = 'SW: strange' WHERE device_id = 3 AND name = 'ether7'`,
		`INSERT INTO device_neighbors (device_id, interface, mac, identity, platform, found_by, caps) VALUES (3,'ether7','00:1B:21:00:00:09','strange','Tenda','lldp','bridge')`,
		`UPDATE interfaces SET comment = 'NET: unmanaged sw - said to be one device' WHERE device_id = 4 AND name = 'ether6'`,
		`INSERT INTO map_port_kinds (device_id, iface, kind) VALUES (4,'ether6','one')`,
		`INSERT INTO map_hosts (device_id, mac, iface, wifi, first_seen, last_seen, online) VALUES (2,'00:1B:21:00:00:01','ether15',0,1,1,1),(2,'00:1B:21:00:00:02','ether15',0,1,1,1),(2,'00:1B:21:00:00:03','ether15',0,1,1,0)`,
		// a telephone behind that switch tells of itself
		`INSERT INTO device_neighbors (device_id, interface, mac, identity, platform, found_by, caps) VALUES (2,'ether15','00:1B:21:00:00:01','GRP2602','','lldp','bridge,telephone')`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	inside := func(got string, want ...string) bool { // these, and no other unmanaged switch
		switches := 0
		for _, w := range want {
			if !strings.Contains(" "+got+" ", " "+w+" ") {
				return false
			}
			switches += strings.Count(w, "=s:")
		}
		return strings.Count(got, "=s:") == switches
	}
	got := cablesOf(t, s, 1)
	if !inside(got, "d:2/ether15=s:2:ether15/", "d:2/ether17=s:2:ether17/", "n:00:1b:21:00:00:01/=s:2:ether15/") {
		t.Errorf("by the comments: %s", got)
	}
	if err := s.SetMapPort(ctx, 2, "ether21", "switch"); err != nil {
		t.Fatal(err)
	}
	if err := s.NameOnMap(ctx, 2, "ether21", "Reception"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveTopologyLayout(ctx, TopologyView(&site, false, false), map[string]TopoPos{"s:2:ether21": {X: 5, Y: 6}}); err != nil {
		t.Fatal(err)
	}
	top, err := s.Topology(ctx, nil, &site, false, false)
	if err != nil {
		t.Fatal(err)
	}
	seb, hand := top.node("s:2:ether15"), top.node("s:2:ether21")
	if seb == nil || hand == nil {
		t.Fatalf("nodes: %+v", top.Nodes)
	}
	if seb.Port != "ether15" || seb.Clients != 2 || seb.Said != "guard room, TEL 555 + PC x" || seb.Managed {
		t.Errorf("by the comment: %+v", seb)
	}
	if hand.Own != "Reception" || top.Layout["s:2:ether21"] != (TopoPos{X: 5, Y: 6}) {
		t.Errorf("by hand: %+v, %+v", hand, top.Layout)
	}
	// remembered cables are between devices only
	if err := s.RecordCables(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM map_cables").Scan(&n); err != nil || n != len(vlanTree) {
		t.Errorf("remembered: %d, %v", n, err)
	}
}
