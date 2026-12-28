package fleet

import (
	"context"
	"strings"
	"testing"

	"mayak/internal/auth"
)

func TestTopology(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(q, err)
		}
	}
	exec("INSERT INTO sites (id, name) VALUES (1, 'A'), (2, 'B')")
	exec(`INSERT INTO devices (id, name, host, site_id, method, status) VALUES
		(1, 'gw', '10.0.0.1', 1, 'ssh', 'online'), (2, 'sw', '10.0.0.2', 1, 'ssh', 'online'),
		(3, 'ap', '10.0.0.3', 1, 'ssh', 'offline'), (4, 'far', '10.9.0.1', 2, 'ssh', 'online')`)
	exec(`INSERT INTO interfaces (device_id, name, type, mac, addresses) VALUES
		(1, 'ether2', 'ether', 'AA:00:00:00:00:01', '["192.168.1.1/24"]'), (1, 'ether3', 'ether', '', '[]'),
		(1, 'ether5', 'ether', '', '[]'),
		(2, 'ether1', 'ether', 'AA:00:00:00:00:02', '[]'), (2, 'ether2', 'ether', '', '[]'),
		(3, 'wlan1', 'wlan', 'AA:00:00:00:00:03', '[]')`)
	exec("UPDATE interfaces SET running = 1") // a cable is plugged in: a port without a link has none (queue 107)
	exec(`INSERT INTO device_neighbors (device_id, interface, address, mac, identity, platform) VALUES
		(1, 'ether2', '', 'aa:00:00:00:00:02', 'switch-x', 'MikroTik'),   -- sw by MAC, two cables
		(1, 'ether3', '', 'aa:00:00:00:00:02', 'switch-x', 'MikroTik'),
		(2, 'ether1', '192.168.1.1', '', '', 'MikroTik'),                 -- gw by an interface address
		(3, 'wlan1', '', '', 'SW', 'MikroTik'),                           -- sw by name, any case, over radio
		(1, 'ether5', '10.0.0.77', 'bb:00:00:00:00:09', 'printer', ''),  -- unmanaged
		(2, 'ether2', '', 'BB:00:00:00:00:09', 'printer', ''),           -- the same one, seen twice
		(1, 'ether2', '', 'aa:00:00:00:00:01', 'gw', 'MikroTik'),        -- itself: no link
		(4, 'ether1', '10.0.0.1', '', 'gw', 'MikroTik')                  -- another site's router sees gw`)

	site := int64(1)
	top, err := s.Topology(ctx, nil, &site, false, false)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for _, n := range top.Nodes {
		keys = append(keys, n.Key)
	}
	if got := strings.Join(keys, " "); got != "d:1 d:2 d:3 d:4 n:bb:00:00:00:00:09" { // d:4: another site's, it sees gw
		t.Fatalf("nodes: %s", got)
	}
	link := func(a, b string) *TopoLink {
		for i := range top.Links {
			if top.Links[i].A == a && top.Links[i].B == b {
				return &top.Links[i]
			}
		}
		return nil
	}
	if l := link("d:1", "d:2"); l == nil || l.Cables != 2 || l.Ports[0] != (TopoPort{A: "ether2", B: "ether1"}) || l.Ports[1] != (TopoPort{A: "ether3", B: ""}) || l.Wireless {
		t.Fatalf("gw–sw: %+v", l)
	}
	if l := link("d:2", "d:3"); l == nil || !l.Wireless || l.Ports[0] != (TopoPort{A: "", B: "wlan1", Down: true}) {
		t.Fatalf("sw–ap over radio, ap does not answer: %+v", l)
	}
	if l := link("d:1", "n:bb:00:00:00:00:09"); l == nil || link("d:2", "n:bb:00:00:00:00:09") == nil {
		t.Fatal("the printer seen by both")
	}
	if l := link("d:1", "d:4"); l == nil || l.Ports[0] != (TopoPort{A: "", B: "ether1"}) {
		t.Fatalf("seen from another site: %+v", l)
	}
	if len(top.Links) != 5 {
		t.Fatalf("links: %+v", top.Links)
	}
	for _, n := range top.Nodes {
		if n.Key == "n:bb:00:00:00:00:09" && (n.Managed || n.Address != "10.0.0.77" || n.Name != "printer") {
			t.Fatalf("unmanaged node: %+v", n)
		}
	}

	// another site's router is shown as outside when linked; a user of site B only sees B
	b := int64(2)
	top, _ = s.Topology(ctx, nil, &b, false, false)
	if len(top.Links) != 1 || top.Links[0].A != "d:1" || top.Links[0].B != "d:4" {
		t.Fatalf("site B: %+v", top.Links)
	}
	for _, n := range top.Nodes {
		if n.Key == "d:1" && !n.Outside {
			t.Fatal("gw is outside site B")
		}
	}
	u := &auth.User{ID: 9, Role: "viewer", SiteScope: []int64{2}}
	top, _ = s.Topology(ctx, u, nil, false, false)
	for _, n := range top.Nodes {
		if n.Key != "d:4" && n.Key != "n:gw" && n.Key != "n:10.0.0.1" {
			t.Fatalf("a user of site B sees %s", n.Key)
		}
	}

	// the layout of a view, saved and replaced
	if err := s.SaveTopologyLayout(ctx, "site:1", map[string]TopoPos{"d:1": {10, 20}, "d:9": {1, 1}}); err != nil {
		t.Fatal(err)
	}
	top, _ = s.Topology(ctx, nil, &site, false, false)
	if len(top.Layout) != 1 || top.Layout["d:1"] != (TopoPos{10, 20}) {
		t.Fatalf("layout: %+v", top.Layout)
	}
	_ = s.SaveTopologyLayout(ctx, "site:1", nil)
	top, _ = s.Topology(ctx, nil, &site, false, false)
	if len(top.Layout) != 0 {
		t.Fatal("reset")
	}
}

func TestLowerSpeed(t *testing.T) {
	for _, c := range [][4]string{
		{"1Gbps", "100Mbps", "100Mbps", "1Gbps"}, {"100Mbps", "1Gbps", "100Mbps", "1Gbps"},
		{"1Gbps", "1Gbps", "1Gbps", ""}, {"1Gbps", "", "1Gbps", ""}, {"1G", "1Gbps", "1G", ""},
	} {
		if s, f := lowerSpeed(c[0], c[1]); s != c[2] || f != c[3] {
			t.Errorf("lowerSpeed(%q, %q) = %q, %q; want %q, %q", c[0], c[1], s, f, c[2], c[3])
		}
	}
}
