package routeros

import (
	"strings"
	"testing"
)

func TestRouteCountCommandAndAnswer(t *testing.T) {
	cmd := RouteCountCommand("/ip route")
	for _, p := range append([]string{"active"}, RouteProtocols...) {
		if !strings.Contains(cmd, "/ip route find where "+p+"]") {
			t.Fatalf("%s not counted: %s", p, cmd)
		}
	}
	if !strings.HasPrefix(cmd, ":put ([:len [/ip route find]].") {
		t.Fatalf("command: %s", cmd)
	}
	c, ok := RouteCountsFromText("14,12,3,2,1,5,1,0\r\n")
	if !ok || c.Total != 14 || c.Active != 12 || c.By["bgp"] != 5 || c.By["other"] != 2 {
		t.Fatalf("%+v %v", c, ok)
	}
	for _, bad := range []string{"", "1,2,3", "a,b,c,d,e,f,g,h", "1,1,1,1,1,1,1,-1", "bad command name find"} {
		if _, ok := RouteCountsFromText(bad); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestRouteCountsFromRecords(t *testing.T) {
	c := RouteCountsFromRecords([]Record{
		{"dst-address": "10.0.2.0/24", "connect": "true", "active": "true", "dynamic": "true"},
		{"dst-address": "0.0.0.0/0", "dhcp": "true", "active": "true"},
		{"dst-address": "192.0.2.0/24", "static": "true", "active": "false"},
		{"dst-address": "198.51.100.0/24", "active": "true"},
	})
	if c.Total != 4 || c.Active != 3 || c.By["connect"] != 1 || c.By["dhcp"] != 1 || c.By["static"] != 1 || c.By["other"] != 1 || c.By["bgp"] != 0 {
		t.Fatalf("%+v", c)
	}
}

func TestRoutingNeighbors(t *testing.T) {
	v6 := IPv6NeighborsFromRecords([]Record{
		{"address": "fe80::1", "interface": "ether1", "mac-address": "aa:bb:cc:00:00:01", "router": "true", "status": "reachable"},
		{"address": "10.0.0.1", "interface": "ether1"},
		{"address": "junk"},
	})
	if len(v6) != 1 || v6[0].MAC != "AA:BB:CC:00:00:01" || !v6[0].Router || v6[0].Status != "reachable" {
		t.Fatalf("%+v", v6)
	}
	o := OSPFNeighborsFromRecords([]Record{
		{"instance": "default-v2", "area": "backbone", "address": "192.0.2.2", "router-id": "192.0.2.2", "state": "Full", "state-changes": "6", "adjacency": "3h2m"},
		{"instance": "x"},
	})
	if len(o) != 1 || o[0].State != "Full" || *o[0].StateChanges != 6 || o[0].Adjacency != "3h2m" {
		t.Fatalf("%+v", o)
	}
}
