package fleet

import (
	"context"
	"testing"

	"mayak/internal/auth"
)

func TestDiscovery(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(q, err)
		}
	}
	exec("INSERT INTO sites (id, name) VALUES (1, 'A'), (2, 'B')")
	exec(`INSERT INTO devices (id, name, host, host2, site_id, method, tags) VALUES
		(1, 'gw', '10.0.0.1', '172.16.0.1', 1, 'ssh', '["Demo"]'), (2, 'sw', 'sw.lan', NULL, 1, 'ssh', '[]'),
		(3, 'far', '10.9.0.1', NULL, 2, 'ssh', 'not json')`)
	exec(`INSERT INTO interfaces (device_id, name, type, mac, addresses) VALUES
		(1, 'ether2', 'ether', 'AA:00:00:00:00:01', '["192.168.1.1/24"]'),
		(3, 'ether1', 'ether', 'CC:00:00:00:00:03', '[]')`)
	exec(`INSERT INTO device_neighbors (device_id, interface, address, mac, identity, platform, board, version) VALUES
		(1, 'ether2', '192.168.1.20', 'bb:00:00:00:00:01', 'office-ap', 'MikroTik', 'cAP ax', '7.24.4'),
		(2, 'ether1', '192.168.1.20', 'BB:00:00:00:00:01', 'office-ap', 'MikroTik', '', ''),  -- the same, seen twice
		(1, 'ether3', '192.168.1.30', '', 'printer', '', '', ''),
		(1, 'ether4', '', 'dd:00:00:00:00:01', 'no-address', 'MikroTik', '', ''),
		(1, 'ether5', '192.168.1.40', 'cc:00:00:00:00:03', 'far', 'MikroTik', '', ''),        -- far by MAC: a device here
		(2, 'ether2', '192.168.1.50', '', 'GW', 'MikroTik', '', ''),                         -- gw by name
		(3, 'ether1', '10.9.0.50', '', 'b-only', 'MikroTik', '', '')`)

	all, err := s.Candidates(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, c := range all {
		names = append(names, c.Identity)
	}
	if got := join(names); got != "b-only office-ap printer no-address" {
		t.Fatalf("candidates: %s", got)
	}
	ap := all[1]
	if ap.Address != "192.168.1.20" || ap.MAC != "BB:00:00:00:00:01" || ap.Board != "cAP ax" || !ap.MikroTik || join(ap.SeenBy) != "gw sw" {
		t.Fatalf("office-ap: %+v", ap)
	}
	if all[2].MikroTik {
		t.Error("the printer is no MikroTik")
	}

	// a user of site B sees only what B's devices list; site A's routers stay hidden
	b, err := s.Candidates(ctx, &auth.User{ID: 9, Role: "admin", SiteScope: []int64{2}})
	if err != nil || len(b) != 1 || b[0].Identity != "b-only" || join(b[0].SeenBy) != "far" {
		t.Fatalf("site B: %+v %v", b, err)
	}
	// an address from the ARP table (SPEC M16.9) is marked; one that is a
	// device's address makes the neighbour that device
	exec(`INSERT INTO device_neighbors (device_id, interface, address, mac, identity, platform, board, version, address_from_arp) VALUES
		(3, 'ether2', '10.9.0.60', 'ee:00:00:00:00:01', 'arp-one', 'MikroTik', '', '7.23.4', 1),
		(3, 'ether3', '10.9.0.1', 'ee:00:00:00:00:02', 'is-far', 'MikroTik', '', '', 1)`)
	b, err = s.Candidates(ctx, &auth.User{ID: 9, Role: "admin", SiteScope: []int64{2}})
	if err != nil || len(b) != 2 || b[0].Identity != "arp-one" || !b[0].FromARP || b[0].Address != "10.9.0.60" || b[1].FromARP {
		t.Fatalf("site B with ARP: %+v %v", b, err)
	}
	exec("DELETE FROM device_neighbors WHERE address_from_arp = 1")
	// no platform, the build time after the channel: a MikroTik all the same
	// (RouterOS 7.24 on a real fleet, SPEC M16.9)
	exec(`INSERT INTO device_neighbors (device_id, interface, address, mac, identity, platform, board, version) VALUES
		(3, 'ether4', '10.9.0.70', 'ee:00:00:00:00:03', 'cap-ac', '', 'RBcAPGi-5acD2nD', '7.22.1 (stable) 2026-03-23 14:35:15'),
		(3, 'ether5', '10.9.0.71', 'ee:00:00:00:00:04', 'phone', '', '', '1.0.11.40'),
		(3, 'ether6', '', 'ee:00:00:00:00:05', 'crs326', '', 'CRS326-24G-2S+', '7.25.3 2026-12-07 12:09:26')`)
	b, err = s.Candidates(ctx, &auth.User{ID: 9, Role: "admin", SiteScope: []int64{2}})
	byName := map[string]Candidate{}
	for _, c := range b {
		byName[c.Identity] = c
	}
	if err != nil || !byName["cap-ac"].MikroTik || byName["cap-ac"].Version != "7.22.1 (stable)" || byName["phone"].MikroTik ||
		!byName["crs326"].MikroTik || byName["crs326"].Version != "7.25.3" {
		t.Fatalf("no platform: %+v %v", b, err)
	}
	exec("DELETE FROM device_neighbors WHERE identity IN ('cap-ac', 'phone', 'crs326')")

	seen, err := s.Recognise(ctx, []string{"10.0.0.1", "172.16.0.1", "192.168.1.1", "192.168.1.20", "192.168.1.40", "192.168.1.50", "10.5.5.5", "10.7.7.7"},
		map[string][]string{"sw.lan": {"10.7.7.7"}})
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{"10.0.0.1": "gw", "172.16.0.1": "gw", "192.168.1.1": "gw", "192.168.1.40": "far",
		"192.168.1.50": "gw", "10.7.7.7": "sw"} {
		if d := seen[addr].Device; d == nil || d.Name != want {
			t.Errorf("%s: %+v, want %s", addr, seen[addr], want)
		}
	}
	if n := seen["192.168.1.20"]; n.Device != nil || n.Neighbour == nil || n.Neighbour.Identity != "office-ap" {
		t.Errorf("office-ap: %+v", n)
	}
	if _, ok := seen["10.5.5.5"]; ok {
		t.Error("an unknown address is known")
	}

	hosts, err := s.DNSHosts(ctx)
	if err != nil || join(hosts) != "sw.lan" {
		t.Errorf("dns hosts: %v %v", hosts, err)
	}
	demo, err := s.DemoHosts(ctx)
	if err != nil || len(demo) != 2 || !demo["10.0.0.1"] || !demo["172.16.0.1"] {
		t.Errorf("demo hosts: %v %v", demo, err)
	}
}

func join(list []string) string {
	out := ""
	for i, s := range list {
		if i > 0 {
			out += " "
		}
		out += s
	}
	return out
}
