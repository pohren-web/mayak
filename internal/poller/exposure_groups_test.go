package poller

import (
	"testing"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// Queue 125: rules for a group of interfaces are decided when the type of the
// uplink is one counted on a CHR, and left undecided otherwise. A drop that is
// not understood never closes, but is named beside "open".
func TestExposureGroups(t *testing.T) {
	drop := func(k, v string) routeros.Record { return routeros.Record{"chain": "input", "action": "drop", k: v} }
	const left = "no input rule drops it (the chain accepts what is left)"
	for _, c := range []struct {
		name, kind  string
		raw, filter []routeros.Record
		want, why   string
	}{
		{"a port in all-ethernet", "ether", nil, []routeros.Record{drop("in-interface", "all-ethernet")}, "closed", "up: rule #0 drops it"},
		{"a port is not in all-ppp", "ether", nil, []routeros.Record{drop("in-interface", "all-ppp")}, "open", "from up: " + left},
		{"pppoe in all-ppp", "pppoe-out", nil, []routeros.Record{drop("in-interface", "all-ppp")}, "closed", "up: rule #0 drops it"},
		{"pppoe is not in all-ethernet: its drop does not help", "pppoe-out", nil, []routeros.Record{drop("in-interface", "all-ethernet")}, "open", "from up: " + left},
		{"a vlan in all-vlan", "vlan", nil, []routeros.Record{drop("in-interface", "all-vlan")}, "closed", "up: rule #0 drops it"},
		{"a vlan is not in all-ethernet", "vlan", nil, []routeros.Record{drop("in-interface", "all-ethernet")}, "open", "from up: " + left},
		{"a bridge is in none", "bridge", nil, []routeros.Record{drop("in-interface", "all-ethernet")}, "open", "from up: " + left},
		{"all but all-ppp", "ether", nil, []routeros.Record{drop("in-interface", "!all-ppp")}, "closed", "up: rule #0 drops it"},
		{"all but all-ethernet", "ether", nil, []routeros.Record{drop("in-interface", "!all-ethernet")}, "open", "from up: " + left},
		{"an accept for all-ppp", "pppoe-out", nil, []routeros.Record{{"chain": "input", "action": "accept", "in-interface": "all-ppp"}, {"chain": "input", "action": "drop"}}, "open", "from up: rule #0 accepts it"},
		{"an lte uplink is not decided", "lte", nil, []routeros.Record{drop("in-interface", "all-ethernet")}, "open", "from up: " + left + "; not counted: rule #0 may drop it (in-interface=all-ethernet)"},
		{"nor all-wireless", "ether", nil, []routeros.Record{{"chain": "input", "action": "accept", "in-interface": "all-wireless"}, {"chain": "input", "action": "drop"}}, "unclear", "from up: rule #0 may accept it (in-interface=all-wireless)"},
		{"a type not known", "", nil, []routeros.Record{drop("in-interface", "all-ppp")}, "open", "from up: " + left + "; not counted: rule #0 may drop it (in-interface=all-ppp)"},
		{"in raw", "ether", []routeros.Record{{"chain": "prerouting", "action": "drop", "in-interface": "all-ethernet"}}, nil, "closed", "up: rule #0 in raw drops it"},
		{"undecided in raw and before an accept", "ether", []routeros.Record{{"chain": "prerouting", "action": "drop", "limit": "1,5:packet"}},
			[]routeros.Record{drop("time", "0s-8h,mon"), {"chain": "input", "action": "accept"}, drop("psd", "21,3s,3,1")}, "open",
			"from up: rule #1 accepts it; not counted: rule #0 in raw may drop it (limit=1,5:packet); not counted: rule #0 may drop it (time=0s-8h,mon)"},
		{"three are named, no more", "ether", nil, []routeros.Record{drop("time", "a"), drop("time", "b"), drop("time", "c"), drop("time", "d")}, "open",
			"from up: " + left + "; not counted: rule #0 may drop it (time=a); not counted: rule #1 may drop it (time=b); not counted: rule #2 may drop it (time=c)"},
		{"nothing to add to closed", "ether", nil, []routeros.Record{drop("time", "a"), {"chain": "input", "action": "drop"}}, "closed", "up: rule #1 drops it"},
		{"the undecided drop of another port", "ether", nil, []routeros.Record{{"chain": "input", "action": "drop", "protocol": "udp", "time": "a"}}, "open", "from up: " + left},
	} {
		tables := withRaw(c.raw, c.filter, nil)
		if c.kind != "" {
			tables = append(tables, KindsTable([]fleet.IfaceSnap{{Name: "up", Type: c.kind, Addresses: []string{"198.51.100.2/30"}}}))
		}
		if e := ExposureOf([]OpenPort{{"ssh", 22}}, []string{"up"}, tables)[0]; e.Verdict != c.want || e.Why != c.why {
			t.Errorf("%s: %s (%s), want %s (%s)", c.name, e.Verdict, e.Why, c.want, c.why)
		}
	}
}

// An uplink with no address of its own (a bridge port, a port under PPPoE)
// hands its packets to another interface: its type decides nothing, or a drop
// for all-ethernet would be called "closed" and stop nobody.
func TestExposureGroupsNoAddress(t *testing.T) {
	tables := append(rules(routeros.Record{"chain": "input", "action": "drop", "in-interface": "all-ethernet"}), KindsTable([]fleet.IfaceSnap{{Name: "ether1", Type: "ether"}}))
	e := ExposureOf([]OpenPort{{"ssh", 22}}, []string{"ether1"}, tables)[0]
	if want := "from ether1: no input rule drops it (the chain accepts what is left); not counted: rule #0 may drop it (in-interface=all-ethernet)"; e.Verdict != "open" || e.Why != want {
		t.Fatalf("%s (%s), want open (%s)", e.Verdict, e.Why, want)
	}
}
