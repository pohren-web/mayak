package poller

import (
	"errors"
	"strings"
	"testing"

	"mayak/internal/routeros"
)

func TestRoutingSSH(t *testing.T) {
	var asked []string
	run := func(cmd string) (string, error) {
		asked = append(asked, cmd)
		switch {
		case strings.Contains(cmd, "/ip route find"):
			return "9,8,3,2,1,3,0,0\r\n", nil
		case strings.Contains(cmd, "/ipv6"):
			return "", errors.New("bad command name ipv6 (the package is off)")
		case strings.Contains(cmd, "/routing ospf neighbor"):
			return `[{"address":"192.0.2.2","router-id":"192.0.2.2","state":"Full","area":"backbone","state-changes":4}]`, nil
		}
		return "", errors.New("unexpected " + cmd)
	}
	r := routingSSH(run)
	if r == nil || r.V4 == nil || r.V4.Total != 9 || r.V4.By["bgp"] != 3 || r.V4.By["other"] != 0 || r.V6 != nil {
		t.Fatalf("%+v", r)
	}
	if len(r.IPv6Neighbors) != 0 || len(r.OSPF) != 1 || r.OSPF[0].State != "Full" || *r.OSPF[0].StateChanges != 4 {
		t.Fatalf("%+v", r)
	}
	for _, c := range asked {
		if strings.Contains(c, "/ipv6 neighbor") {
			t.Fatal("IPv6 neighbours asked with the ipv6 package off")
		}
		if strings.Contains(c, "route print") {
			t.Fatalf("a route table printed: %s", c)
		}
	}
	if routingSSH(func(string) (string, error) { return "", errors.New("down") }) != nil {
		t.Fatal("nothing read is nil: the old value stays")
	}
}

func TestRoutingREST(t *testing.T) {
	var paths []string
	get := func(path string, dst any) error {
		paths = append(paths, path)
		recs := dst.(*[]routeros.Record)
		switch {
		case strings.HasPrefix(path, "/ip/route?.proplist="):
			*recs = []routeros.Record{{"connect": "true", "active": "true"}, {"dhcp": "true", "active": "true"}}
		case strings.HasPrefix(path, "/ipv6/route?.proplist="):
			*recs = []routeros.Record{{"connect": "true", "active": "true"}}
		case path == "/ipv6/neighbor":
			*recs = []routeros.Record{{"address": "fe80::1", "interface": "ether1", "router": "true"}}
		case path == "/routing/ospf/neighbor":
			*recs = []routeros.Record{}
		default:
			return errors.New("unexpected " + path)
		}
		return nil
	}
	r := routingREST(get)
	if r == nil || r.V4.Total != 2 || r.V4.By["dhcp"] != 1 || r.V6.Total != 1 || len(r.IPv6Neighbors) != 1 || len(r.OSPF) != 0 {
		t.Fatalf("%+v (asked %v)", r, paths)
	}
}
