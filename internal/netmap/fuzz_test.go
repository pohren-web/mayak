package netmap

// Fuzz test of the map (queue 132): tables of switches, names and comments
// are what the network says; the rules never fail over them, and a thing is
// placed at a device that is there, once.

import (
	"strings"
	"testing"

	"mayak/internal/routeros"
)

func FuzzPlace(f *testing.F) {
	f.Add("mac-address=02:00:00:00:00:01;on-interface=ether1;vid=10;bridge=b;dynamic=true\nmac-address=02:00:00:00:00:02;on-interface=ether2",
		"active-mac-address=02:00:00:00:00:01;active-address=10.0.0.5;host-name=pc-1;status=bound", "ether1", "02:00:00:00:00:09", "PC office 12", uint8(3))
	f.Add("mac-address=;on-interface=\nmac-address=zz", "mac-address=02:00:00:00:00:01;address=::", "", "", "", uint8(255))
	f.Fuzz(func(t *testing.T, hosts, leases, port, mac, label string, bits uint8) {
		table := func(text string) (out []routeros.Record) {
			for _, l := range strings.Split(text, "\n") {
				out = append(out, routeros.ParseAsValue(l)...)
			}
			return out
		}
		h, l := table(hosts), table(leases)
		if len(h)+len(l) > 200 {
			return
		}
		a := Device{ID: 1, Name: label, Ports: map[string]Port{port: {Comment: label, Uplink: bits&64 != 0}}, Read: &Read{At: 10, Hosts: h, Leases: l, ARP: l, Ports: h, Old: bits&1 != 0, NoRoles: bits&2 != 0},
			Neighbors: []Neighbor{{Port: port, MAC: mac, DeviceID: 2}}}
		b := Device{ID: 2, Name: port, AP: bits&4 != 0, Left: bits&8 != 0, CAPs: map[string]int64{label: 1}, Stations: []Station{{Interface: port, MAC: mac, Name: label}},
			Ports: map[string]Port{port: {Comment: label, Uplink: bits&64 != 0}}, Neighbors: []Neighbor{{Port: port, MAC: mac, DeviceID: 1}}}
		if bits&16 != 0 {
			b.Read = &Read{At: 20, Hosts: l, Leases: h, ARP: h, Ports: l}
		}
		if bits&32 != 0 {
			b.Neighbors[0].DeviceID = 2 // its own neighbour: a loop
		}
		list, _ := Place([]Device{a, b}, map[string]int64{mac: 2})
		seen := map[string]bool{}
		for _, x := range list {
			if x.DeviceID != 1 && x.DeviceID != 2 {
				t.Fatalf("placed at a device that is not there: %+v", x)
			}
			if seen[x.MAC] {
				t.Fatalf("placed twice: %+v", x)
			}
			seen[x.MAC] = true
			Virtual(x.MAC)
			Random(x.MAC)
		}
		ParseLabel(label)
		Virtual(mac)
		Random(mac)
		Gear(port, label, mac)
		GroupOf([]Group{{ID: 1, Words: []string{port, label}}}, 0, 0, 0, label, port, mac)
	})
}
