package routeros

import (
	"reflect"
	"testing"
)

func TestCleanMAC(t *testing.T) {
	for in, want := range map[string]string{
		"aa:bb:cc:dd:ee:ff":   "AA:BB:CC:DD:EE:FF",
		" AA-BB-CC-DD-EE-0F ": "AA:BB:CC:DD:EE:0F",
	} {
		if got, ok := CleanMAC(in); !ok || got != want {
			t.Errorf("CleanMAC(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
	// nothing else may reach a command or a URL
	for _, in := range []string{"", "00:00:00:00:00:00", "AA:BB:CC:DD:EE", "AA:BB:CC:DD:EE:FF:00", "AABBCCDDEEFF",
		"AA:BB:CC:DD:EE:F]", "AA:BB:CC:DD:EE:FF]; /system reboot", "AA:BB:CC:DD:EE:FF&x=1", "GG:BB:CC:DD:EE:FF"} {
		if got, ok := CleanMAC(in); ok {
			t.Errorf("CleanMAC(%q) = %q, accepted", in, got)
		}
	}
}

func TestARPWantedAndCommands(t *testing.T) {
	list := []Neighbor{
		{Identity: "has", Address: "10.0.0.2", MAC: "AA:AA:AA:AA:AA:01"},
		{Identity: "a", MAC: "aa:aa:aa:aa:aa:02"},
		{Identity: "a-again", MAC: "AA:AA:AA:AA:AA:02"}, // the same MAC on another port
		{Identity: "bad", MAC: "AA:AA:AA:AA:AA:02]; /system reboot"},
		{Identity: "none"},
		{Identity: "b", MAC: "AA:AA:AA:AA:AA:03"},
		{Identity: "c", MAC: "AA:AA:AA:AA:AA:04"},
	}
	if got := ARPWanted(list, 10); !reflect.DeepEqual(got, []string{"AA:AA:AA:AA:AA:02", "AA:AA:AA:AA:AA:03", "AA:AA:AA:AA:AA:04"}) {
		t.Fatalf("wanted %v", got)
	}
	if got := ARPWanted(list, 2); len(got) != 2 {
		t.Fatalf("at most 2: %v", got)
	}
	if got := ARPWanted(list[:1], 10); got != nil {
		t.Fatalf("every neighbour has an address: %v", got)
	}
	if c := ARPCommand("AA:AA:AA:AA:AA:02"); c != ":put [/ip arp print as-value where mac-address=AA:AA:AA:AA:AA:02]" {
		t.Fatal(c)
	}
	if p := ARPPath("AA:AA:AA:AA:AA:02"); p != "/ip/arp?mac-address=AA:AA:AA:AA:AA:02" {
		t.Fatal(p)
	}
}

func TestARPAddress(t *testing.T) {
	const mac = "AA:AA:AA:AA:AA:02"
	e := func(addr, m, status string) Record {
		return Record{"address": addr, "mac-address": m, "interface": "bridge", "status": status}
	}
	cases := []struct {
		name string
		recs []Record
		want string
	}{
		{"none", nil, ""},
		{"one", []Record{e("10.0.0.7", mac, "reachable")}, "10.0.0.7"},
		{"lower-case MAC", []Record{e("10.0.0.7", "aa:aa:aa:aa:aa:02", "stale")}, "10.0.0.7"},
		{"the same twice", []Record{e("10.0.0.7", mac, "reachable"), e("10.0.0.7", mac, "permanent")}, "10.0.0.7"},
		{"two addresses: not known which", []Record{e("10.0.0.7", mac, "reachable"), e("10.0.1.7", mac, "reachable")}, ""},
		{"failed and incomplete skipped", []Record{e("10.0.0.8", mac, "failed"), e("10.0.0.9", mac, "incomplete"), e("10.0.0.7", mac, "")}, "10.0.0.7"},
		{"invalid skipped", []Record{{"address": "10.0.0.8", "mac-address": mac, "invalid": "true"}}, ""},
		{"another MAC skipped", []Record{e("10.0.0.8", "AA:AA:AA:AA:AA:03", "reachable")}, ""},
		{"not an IPv4 address", []Record{e("fe80::1", mac, "reachable"), e("router", mac, "reachable")}, ""},
	}
	for _, c := range cases {
		if got := ARPAddress(c.recs, mac); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFillFromARP(t *testing.T) {
	list := []Neighbor{
		{Identity: "has", Address: "10.0.0.2", MAC: "AA:AA:AA:AA:AA:01"},
		{Identity: "a", MAC: "aa:aa:aa:aa:aa:02"},
		{Identity: "b", MAC: "AA:AA:AA:AA:AA:03"},
	}
	FillFromARP(list, map[string][]Record{
		"AA:AA:AA:AA:AA:01": {{"address": "10.9.9.9", "mac-address": "AA:AA:AA:AA:AA:01"}},
		"AA:AA:AA:AA:AA:02": {{"address": "10.0.0.7", "mac-address": "AA:AA:AA:AA:AA:02", "status": "reachable"}},
	})
	if list[0].Address != "10.0.0.2" || list[0].FromARP {
		t.Fatalf("a reported address is kept: %+v", list[0])
	}
	if list[1].Address != "10.0.0.7" || !list[1].FromARP {
		t.Fatalf("from ARP: %+v", list[1])
	}
	if list[2].Address != "" || list[2].FromARP {
		t.Fatalf("no entry, no address: %+v", list[2])
	}
}
