package netmap

import (
	"fmt"
	"testing"

	"mayak/internal/routeros"
)

type rows = []routeros.Record

func host(port string, macs ...string) rows {
	var out rows
	for _, m := range macs {
		out = append(out, routeros.Record{"mac-address": m, "on-interface": port, "bridge": "br", "local": "false"})
	}
	return out
}

func mac(n int) string { return fmt.Sprintf("00:1B:21:00:00:%02X", n) }

func join(list ...rows) rows {
	var out rows
	for _, l := range list {
		out = append(out, l...)
	}
	return out
}

func placeOf(t *testing.T, list []Host, m string) Host {
	t.Helper()
	for _, h := range list {
		if h.MAC == m {
			return h
		}
	}
	t.Fatalf("%s has no place in %+v", m, list)
	return Host{}
}

// gw — core — sw — (ap); 1 hangs off sw, 2 off core, 3 off a port of gw that
// is in no bridge, 4 is on the Wi-Fi of ap, 5 behind an unmanaged switch
// between core and sw.
func network() ([]Device, map[string]int64) {
	gw, core, sw, ap := "48:00:00:00:00:01", "48:00:00:00:00:02", "48:00:00:00:00:03", "48:00:00:00:00:04"
	owner := map[string]int64{gw: 1, core: 2, sw: 3, ap: 4}
	return []Device{
		{ID: 1, Name: "gw", Ports: map[string]Port{"ether5": {Type: "ether"}, "ether1": {Type: "ether", Uplink: true}, "br": {Type: "bridge"}},
			CAPs: map[string]int64{"hall-ap": 4}, Stations: []Station{{Interface: "5G-hall-ap-1", MAC: mac(4), SSID: "work"}},
			Read: &Read{At: 100, Hosts: host("ether2", core, sw, ap, mac(1), mac(2), mac(4), mac(5)), Ports: rows{{"interface": "ether2"}},
				Leases: rows{{"mac-address": mac(1), "address": "10.0.0.11", "status": "bound", "host-name": "pc1", "class-id": "MSFT 5.0", "comment": "desk"},
					{"mac-address": mac(2), "address": "10.0.0.12", "status": "waiting", "dynamic": "true"}},
				ARP: rows{{"mac-address": mac(3), "address": "10.5.0.2", "interface": "ether5"}, {"mac-address": mac(9), "address": "203.0.113.1", "interface": "ether1"},
					{"mac-address": mac(2), "address": "10.0.0.2", "interface": "br"}, {"mac-address": mac(8), "address": "10.5.0.8", "interface": "ether5", "complete": "false"}}}},
		{ID: 2, Name: "core", Read: &Read{At: 110, Hosts: join(host("ether1", gw), host("ether2", mac(2)), host("ether7", sw, ap, mac(1), mac(4), mac(5)))}},
		{ID: 3, Name: "sw", Read: &Read{At: 120, Hosts: join(host("ether1", gw, core, mac(2), mac(5)), host("ether8", mac(1)), host("ether9", ap, mac(4)))}},
		{ID: 4, Name: "hall-ap", AP: true},
	}, owner
}

func TestPlace(t *testing.T) {
	devs, owner := network()
	list, sees := Place(devs, owner)
	for m, want := range map[string]string{mac(1): "3 ether8 false", mac(2): "2 ether2 false", mac(3): "1 ether5 false", mac(4): "4 5G-hall-ap-1 true", mac(5): "2 ether7 false"} {
		h := placeOf(t, list, m)
		if got := fmt.Sprint(h.DeviceID, h.Port, h.Wifi); fmt.Sprint(h.DeviceID, " ", h.Port, " ", h.Wifi) != want {
			t.Errorf("%s at %s, want %s", m, got, want)
		}
	}
	if len(list) != 5 {
		t.Errorf("%d things: the devices themselves, the provider and an unanswered address are none", len(list))
	}
	if h := placeOf(t, list, mac(1)); h.Name != "pc1" || h.Class != "MSFT 5.0" || h.Comment != "desk" || fmt.Sprint(h.Addresses) != "[10.0.0.11]" || h.At != 120 {
		t.Errorf("what is known of 1: %+v", h)
	}
	if h := placeOf(t, list, mac(2)); fmt.Sprint(h.Addresses) != "[10.0.0.2]" {
		t.Errorf("a lease that has ended gives no address: %+v", h)
	}
	if fmt.Sprint(sees[1][3], sees[2][3], sees[3][2]) != "[ether2] [ether7] [ether1]" {
		t.Errorf("sees %v", sees)
	}

	// sw was not read: what is behind it is at the port of core that leads there
	devs[2].Read = nil
	list, _ = Place(devs, owner)
	if h := placeOf(t, list, mac(1)); h.DeviceID != 2 || h.Port != "ether7" {
		t.Errorf("behind a switch that was not read: %+v", h)
	}
}

func TestPlaceVLANsAndMoves(t *testing.T) {
	r := join(host("ether3", mac(1)), host("ether3", mac(1)), host("ether4", "33:33:00:00:00:01", "FF:FF:FF:FF:FF:FF", ""))
	r[0]["vid"], r[1]["vid"] = "20", "10"
	r = append(r, routeros.Record{"mac-address": mac(2), "on-interface": "br", "bridge": "br", "local": "true"})
	list, _ := Place([]Device{{ID: 1, Read: &Read{At: 1, Hosts: r}}}, map[string]int64{})
	if len(list) != 1 || fmt.Sprint(list[0].VLANs) != "[10 20]" {
		t.Fatalf("%+v", list)
	}
	// two switches that both have it on a cable of their own and do not see each other
	list, _ = Place([]Device{{ID: 1, Read: &Read{At: 1, Hosts: host("ether3", mac(1), mac(2))}}, {ID: 2, Read: &Read{At: 1, Hosts: host("ether5", mac(1))}}}, nil)
	if h := placeOf(t, list, mac(1)); h.DeviceID != 2 {
		t.Errorf("the port with less on it is nearer: %+v", h)
	}
}

func TestCapOf(t *testing.T) {
	caps := map[string]int64{"ap": 1, "hall-ap": 2, "CAP-1": 3, "CAP-12": 4}
	for iface, want := range map[string]int64{"5G-hall-ap-1": 2, "2G/5G-CAP-12-1": 4, "cap-1-1": 3, "wifi1": 0, "hallap": 0, "x-ap": 1} {
		if got := capOf(caps, iface); got != want {
			t.Errorf("%s: %d, want %d", iface, got, want)
		}
	}
}

func TestLabels(t *testing.T) {
	for in, want := range map[string]string{
		"PC: buh-pc27":                 "pc [buh-pc27] []",
		"TEL: reception + buh-pc2":     "phone [reception buh-pc2] []",
		"prn: Kyocera 10.0.0.5 (hall)": "printer [Kyocera] [10.0.0.5]",
		"UNKN: - confirm":              "unknown [] []",
		"WAN1: Provider":               "uplink [] []",
		"FREE:":                        "free [] []",
		"Port: unused, disabled":       "free [] []",
		"to sw2":                       " [] []",
		"note: 999.1.1.1":              " [] []",
	} {
		l := ParseLabel(in)
		if got := fmt.Sprintf("%s %v %v", l.Kind, l.Names, l.Addrs); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

func TestKinds(t *testing.T) {
	for _, c := range []struct {
		t    Thing
		want string
	}{
		{Thing{MAC: mac(1), Name: "DESKTOP-1AB2C3D"}, "pc"}, {Thing{MAC: mac(1), Class: "MSFT 5.0", Name: "anna"}, "pc"},
		{Thing{MAC: mac(1), Name: "NPI4A5B6C"}, "printer"}, {Thing{MAC: mac(1), Class: "bridge,telephone"}, "phone"},
		{Thing{MAC: mac(1), Class: "yealink"}, "phone"}, {Thing{MAC: mac(1), Class: "bridge"}, "switch"}, {Thing{MAC: mac(1), Class: "bridge,router"}, "router"},
		{Thing{MAC: "BC:24:11:00:00:01"}, "vm"}, {Thing{MAC: "00:15:5D:00:00:01", Class: "MSFT 5.0"}, "vm"}, {Thing{MAC: "BC:24:11:00:00:01", Name: "srv-files"}, "server"},
		{Thing{MAC: mac(1), Class: "android-dhcp-14"}, "mobile"}, {Thing{MAC: "3E:00:00:00:00:01", Wifi: true}, "mobile"}, {Thing{MAC: "3E:00:00:00:00:01"}, ""},
		{Thing{MAC: mac(1), Comment: "camera gate"}, "camera"}, {Thing{MAC: mac(1)}, ""},
	} {
		if got := KindOf(c.t); got != c.want {
			t.Errorf("%+v: %q, want %q", c.t, got, c.want)
		}
	}
	th := func(macs ...string) (out []Thing) {
		for _, m := range macs {
			out = append(out, Thing{MAC: m})
		}
		return out
	}
	for _, c := range []struct {
		things []Thing
		kinds  []string
		want   string
	}{
		{th(mac(1)), []string{"pc"}, ""}, {nil, nil, ""}, {th(mac(1), mac(2)), []string{"phone", "pc"}, "phone"}, {th(mac(1), mac(2)), []string{"pc", "pc"}, "switch"},
		{th(mac(1), mac(2), mac(3)), []string{"phone", "pc", "pc"}, "switch"}, {th(mac(1), "BC:24:11:00:00:01", "BC:24:11:00:00:02"), []string{"server", "vm", "vm"}, "vms"},
		{th(mac(1), mac(2), "BC:24:11:00:00:01"), []string{"", "", "vm"}, "switch"}, {th(mac(1), "3E:00:00:00:00:01", "7A:00:00:00:00:02"), []string{"", "", ""}, "ap"},
	} {
		if got := PortKind(c.things, c.kinds); got != c.want {
			t.Errorf("%v: %q, want %q", c.kinds, got, c.want)
		}
	}
}

// Found by the independent check of the map (2026-12-23).
func TestPlaceWifi(t *testing.T) {
	gw, sw, a1, a2 := "48:00:00:00:00:01", "48:00:00:00:00:03", "48:00:00:00:00:04", "48:00:00:00:00:05"
	owner := map[string]int64{gw: 1, sw: 3, a1: 4, a2: 5}
	// the CAPsMAN interface does not say whose it is
	manager := Device{ID: 1, CAPs: map[string]int64{"hall-ap": 4}, Stations: []Station{{Interface: "cap-wifi1", MAC: mac(4), SSID: "work"}},
		Read: &Read{At: 100, Hosts: host("ether2", sw, a1, mac(4))}}
	access := Device{ID: 3, Read: &Read{At: 100, Hosts: join(host("ether1", gw), host("ether9", a1, mac(4)))}}
	point := Device{ID: 4, AP: true}
	for _, read := range []bool{false, true} {
		if read {
			point.Read = &Read{At: 100, Hosts: join(host("ether1", gw, sw), host("wifi1", mac(4)))}
		}
		l, _ := Place([]Device{manager, access, point}, owner)
		if h := placeOf(t, l, mac(4)); h.DeviceID != 4 || !h.Wifi {
			t.Errorf("access point read %v: %+v", read, h)
		}
	}
	// gone off the air: the switch still has it, on the port of the access point
	point.Read = &Read{At: 100, Hosts: host("ether1", gw, sw)}
	l, _ := Place([]Device{{ID: 1, Read: manager.Read}, access, point}, owner)
	if h := placeOf(t, l, mac(4)); h.Wifi || !h.NearAP {
		t.Errorf("off the air: %+v", h)
	}
	// two access points behind one port: nobody knows which, and every round says the same
	for range 50 {
		l, _ := Place([]Device{
			{ID: 1, CAPs: map[string]int64{"a1": 4, "a2": 5}, Stations: []Station{{Interface: "cap-wifi1", MAC: mac(4)}}, Read: &Read{At: 100, Hosts: host("ether2", sw, a1, a2, mac(4))}},
			{ID: 3, Read: &Read{At: 100, Hosts: join(host("ether1", gw), host("ether7", a1, a2, mac(4)))}},
			{ID: 4, AP: true}, {ID: 5, AP: true}}, owner)
		if h := placeOf(t, l, mac(4)); h.DeviceID != 1 || !h.Wifi {
			t.Fatalf("two access points: %+v", h)
		}
	}
}

// The root of STP is the core, so the router's own port is a root port too;
// the core gives no tables: its things are towards it, not at some switch.
func TestPlaceCoreNotRead(t *testing.T) {
	gw, core, a, b := "48:00:00:00:00:01", "48:00:00:00:00:02", "48:00:00:00:00:03", "48:00:00:00:00:04"
	up := rows{{"interface": "ether1", "role": "root-port"}}
	devs := []Device{
		{ID: 1, Read: &Read{At: 100, Hosts: host("sfp1", core, a, b, mac(1), mac(2), mac(3), mac(4)), Ports: rows{{"interface": "sfp1", "role": "root-port"}},
			Leases: rows{{"mac-address": mac(1), "address": "10.0.0.5", "status": "bound"}}}},
		{ID: 2},
		{ID: 3, Read: &Read{At: 100, Hosts: join(host("ether1", gw, core, b, mac(1), mac(4)), host("ether5", mac(2), mac(3))), Ports: up}},
		{ID: 4, Read: &Read{At: 100, Hosts: join(host("ether1", gw, core, a, mac(1), mac(2), mac(3)), host("ether6", mac(4))), Ports: up}}}
	l, _ := Place(devs, map[string]int64{gw: 1, core: 2, a: 3, b: 4})
	if h := placeOf(t, l, mac(1)); h.DeviceID != 1 || h.Port != "sfp1" || len(h.Behind) != 3 {
		t.Errorf("a thing of the core: %+v", h)
	}
	if h := placeOf(t, l, mac(4)); h.DeviceID != 4 || h.Port != "ether6" {
		t.Errorf("a thing of a switch: %+v", h)
	}
}

// Seen on a real site (2026-12-23): clients of a guest network the manager
// forwards itself are in its table on the CAPsMAN interface.
func TestPlaceManagerForwards(t *testing.T) {
	gw, ap := "48:00:00:00:00:01", "48:00:00:00:00:04"
	devs := []Device{{ID: 1, CAPs: map[string]int64{"site-gw-CAP-hall": 4}, Stations: []Station{{Interface: "5G-site-gw-CAP-hall-1-1", MAC: mac(4), SSID: "guest"}},
		Read: &Read{At: 100, Hosts: join(host("ether2", ap), host("5G-site-gw-CAP-hall-1-1", mac(4)), host("2G-site-gw-CAP-hall-1-1", mac(5)), host("2G-other-1", mac(6)))}}, {ID: 4, AP: true}}
	l, _ := Place(devs, map[string]int64{gw: 1, ap: 4})
	for n, want := range map[int]int64{4: 4, 5: 4, 6: 1} {
		if h := placeOf(t, l, mac(n)); h.DeviceID != want || h.Wifi != (want == 4) {
			t.Errorf("%d: %+v", n, h)
		}
	}
}

func TestGearAndPhones(t *testing.T) {
	for _, c := range []struct {
		caps, platform, name string
		want                 bool
	}{{"router", "", "", false}, {"station-only", "", "x", false}, {"", "", "", false}, {"router", "", "fw", true}, {"bridge,router", "", "", false}, {"bridge", "", "sw", true}, {"wlan-ap", "U6", "", true}, {"", "MikroTik", "", true}} {
		if Gear(c.caps, c.platform, c.name) != c.want {
			t.Errorf("%+v", c)
		}
	}
	for want, th := range map[string]Thing{
		"phone":  {MAC: mac(1), Name: "GRP2602_14:4c", Comment: "Phone: GRP2602G reception"},
		"switch": {MAC: mac(1), Name: "TL-SG1428PE"},
		"pc":     {MAC: mac(1), Name: "GB", Class: "MSFT 5.0"},
		"server": {MAC: mac(1), Comment: "SRV: files"},
		"mobile": {MAC: mac(1), Name: "Ann's phone"},
	} {
		if got := KindOf(th); got != want {
			t.Errorf("%+v: %q, want %q", th, got, want)
		}
	}
	// the switch (2) hears the phone, the router (1) has its lease
	l, _ := Place([]Device{{ID: 1, Read: &Read{At: 100, Hosts: host("ether2", mac(1)), Leases: rows{{"mac-address": mac(1), "class-id": "udhcp"}}}},
		{ID: 2, Neighbors: []Neighbor{{Port: "ether5", MAC: mac(1), Caps: "bridge,telephone"}}}}, nil)
	if h := placeOf(t, l, mac(1)); h.Class != "bridge,telephone" {
		t.Errorf("the class of a phone: %q", h.Class)
	}
}

func TestPlaceOldRead(t *testing.T) {
	gw, a, b := "48:00:00:00:00:01", "48:00:00:00:00:03", "48:00:00:00:00:04"
	devs := []Device{
		{ID: 1, Read: &Read{At: 700, Hosts: join(host("ether3", a), host("ether4", b, mac(1)))}},
		{ID: 3, Read: &Read{At: 100, Old: true, Hosts: join(host("ether1", gw, b), host("ether5", mac(1)))}},
		{ID: 4, Read: &Read{At: 700, Hosts: join(host("ether1", gw, a), host("ether9", mac(1), mac(2), mac(3)))}}}
	l, _ := Place(devs, map[string]int64{gw: 1, a: 3, b: 4})
	if h := placeOf(t, l, mac(1)); h.DeviceID != 4 || h.Port != "ether9" {
		t.Errorf("moved, the old switch not read since: %+v", h)
	}
}
