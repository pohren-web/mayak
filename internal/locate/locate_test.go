package locate

import (
	"fmt"
	"testing"

	"mayak/internal/routeros"
)

type rec = routeros.Record

func TestParse(t *testing.T) {
	for _, bad := range []string{"", "  ", "ab", " 1. "} {
		if _, ok := Parse(bad); ok {
			t.Errorf("%q is a query", bad)
		}
	}
	const mac, ip = "00:00:5E:00:53:0A", "192.0.2.15"
	for q, want := range map[string]bool{
		"00:00:5e:00:53:0a": true, "00-00-5E-00-53-0A": true, "0000.5e00.530a": true, "00005e00530a": true, "53:0a": true,
		"00:00:5e:00:53:0b": false,
		"192.0.2.15":        true, "192.0.2.1": false, "192.0.2.": true, "2.15": false,
		"PRINT": true, "floor 2": true, "scanner": false,
	} {
		p, ok := Parse(q)
		if !ok || p.matches(mac, ip, "printer", "the one on floor 2") != want {
			t.Errorf("%q: matches = %v (understood: %v), want %v", q, !want, ok, want)
		}
	}
	if p, _ := Parse("2001:DB8::25"); !p.matches("", "2001:db8:0::25/64") {
		t.Error("an IPv6 address written another way is not found")
	}
}

// A gateway, a switch behind its ether2 and an access point behind the
// switch's ether24: the printer is on the switch's ether5 with VLAN 10 and 20,
// the phone on the access point's radio.
func fleet() []Router {
	const printer, phone, sw, ap = "00:00:5E:00:53:01", "00:00:5E:00:53:02", "00:00:5E:00:53:AA", "00:00:5E:00:53:BB"
	site := "HQ"
	return []Router{
		{DeviceID: 1, Name: "gw", Site: &site,
			Leases: []rec{{"mac-address": printer, "address": "192.0.2.15", "host-name": "printer", "server": "lan", "status": "bound"},
				{"mac-address": phone, "address": "192.0.2.16", "host-name": "phone-anna", "status": "bound"},
				{"mac-address": "00:00:5E:00:53:03", "address": "192.0.2.17", "host-name": "printer-old", "disabled": "true"}},
			ARP:       []rec{{"mac-address": printer, "address": "192.0.2.15", "interface": "bridge", "status": "reachable"}, {"address": "192.0.2.99", "interface": "bridge"}},
			Hosts:     []rec{{"mac-address": printer, "on-interface": "ether2"}, {"mac-address": phone, "on-interface": "ether2"}, {"mac-address": sw, "on-interface": "ether2"}},
			Neighbors: []Neighbor{{Interface: "ether2,bridge", MAC: sw, Name: "sw-1", DeviceID: 2}}},
		{DeviceID: 2, Name: "sw-1", Own: []string{sw},
			Hosts: []rec{{"mac-address": printer, "on-interface": "ether5", "vid": "10"}, {"mac-address": printer, "on-interface": "ether5", "vid": "20"},
				{"mac-address": phone, "on-interface": "ether24"}, {"mac-address": ap, "on-interface": "ether24"}, {"mac-address": sw, "on-interface": "ether24", "local": "true"}},
			Neighbors: []Neighbor{{Interface: "ether24", MAC: ap, Name: "ap-1", DeviceID: 3}}},
		{DeviceID: 3, Name: "ap-1", Own: []string{ap}, Stations: []Station{{Interface: "wifi1", MAC: phone, SSID: "Office"}}},
	}
}

func find(t *testing.T, q string) []Result {
	t.Helper()
	p, ok := Parse(q)
	if !ok {
		t.Fatalf("%q is not understood", q)
	}
	out, more := Find(p, fleet())
	if more {
		t.Fatalf("%q: more", q)
	}
	return out
}

func TestFind(t *testing.T) {
	// by name on the gateway, the port on a switch that knows only the MAC
	for _, q := range []string{"192.0.2.15", "00:00:5e:00:53:01"} {
		r := find(t, q)
		if len(r) != 1 || !r[0].Found || len(r[0].Seen) != 4 {
			t.Fatalf("%s: %+v", q, r)
		}
		s := r[0].Seen[0]
		if s.Device != "sw-1" || s.Interface != "ether5" || s.Others != 0 || s.Behind != nil || fmt.Sprint(s.VLANs) != "[10 20]" {
			t.Errorf("%s: the place is %+v", q, s)
		}
		if b := r[0].Seen[1]; b.Device != "gw" || b.Kind != "port" || b.Behind == nil || b.Behind.Name != "sw-1" || b.Others != 2 {
			t.Errorf("%s: the way to it is %+v", q, b)
		}
		if fmt.Sprint(r[0].Names, r[0].Addresses) != "[printer] [192.0.2.15]" {
			t.Errorf("%s: %v %v", q, r[0].Names, r[0].Addresses)
		}
	}
	// a Wi-Fi client: the radio before any port
	if r := find(t, "anna"); len(r) != 1 || !r[0].Found || r[0].Seen[0].Kind != "wifi" || r[0].Seen[0].Device != "ap-1" || r[0].Seen[0].SSID != "Office" {
		t.Errorf("phone: %+v", r)
	}
	// a device here, seen as a neighbour; its own port is not "behind itself"
	r := find(t, "ap-1")
	if len(r) != 1 || r[0].Own == nil || r[0].Own.DeviceID != 3 || r[0].Seen[0].Kind != "port" || r[0].Seen[0].Interface != "ether24" || r[0].Seen[0].Behind != nil {
		t.Errorf("ap: %+v", r)
	}
	// a switched-off lease names it, but is no sighting
	if r := find(t, "printer-old"); len(r) != 1 || r[0].Found || len(r[0].Seen) != 0 {
		t.Errorf("switched off: %+v", r)
	}
	if r := find(t, "192.0.2.99"); len(r) != 0 { // an ARP entry nobody answered
		t.Errorf("no MAC: %+v", r)
	}
}

func TestFindTooMany(t *testing.T) {
	var r Router
	for i := range MaxResults + 5 {
		r.Leases = append(r.Leases, rec{"mac-address": fmt.Sprintf("00:00:5E:00:53:%02X", i), "address": fmt.Sprintf("192.0.2.%d", i)})
	}
	q, _ := Parse("192.0.2.")
	if out, more := Find(q, []Router{r}); len(out) != MaxResults || !more {
		t.Errorf("%d, more %v", len(out), more)
	}
}
