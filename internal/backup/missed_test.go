package backup

import (
	"fmt"
	"testing"

	"mayak/internal/fleet"
)

func TestMissedUplinks(t *testing.T) {
	eth := func(name string, addrs ...string) fleet.IfaceSnap {
		return fleet.IfaceSnap{Name: name, Type: "ether", Addresses: addrs}
	}
	const export = "/interface pppoe-client\nadd add-default-route=yes interface=ether3 name=pppoe-out1\nadd interface=ether6 name=pppoe-out2\n" +
		"/ip dhcp-client\nadd interface=ether1\nadd add-default-route=no interface=ether4\nadd disabled=yes interface=ether5\nadd interface=bridge\n" +
		"/ip route\nadd gateway=192.0.2.1\nadd dst-address=0.0.0.0/0 gateway=192.0.2.9%ether7\nadd dst-address=10.0.0.0/8 gateway=ether8\n"
	others := []fleet.IfaceSnap{eth("ether1"), eth("ether2", "203.0.113.5/30"), eth("ether3"), {Name: "pppoe-out1", Type: "pppoe-out"}, eth("ether4"), eth("ether5"),
		{Name: "pppoe-out2", Type: "pppoe-out"}, eth("ether7"), eth("ether8", "100.70.1.1/24", "10.1.1.1/24"), {Name: "bridge", Type: "bridge", Addresses: []string{"203.0.113.65/27"}},
		{Name: "wg", Type: "wg", Addresses: []string{"203.0.113.9/32"}}, {Name: "ether9", Type: "ether", Disabled: true, Addresses: []string{"203.0.113.13/30"}}}
	list := func(known bool) string {
		s := ""
		for _, m := range missed(others, ways(Statements(export)), []string{"ether3", "ether6"}, known) {
			s += fmt.Sprintf("%s %s;", m.Name, m.Why)
		}
		return s
	}
	if got, want := list(true), "ether1 dhcp;ether2 public;pppoe-out1 pppoe;ether7 route;"; got != want {
		t.Errorf("a router with one uplink known: %q, want %q", got, want)
	}
	if got, want := list(false), "ether2 public;"; got != want { // a switch gets its address by DHCP, too
		t.Errorf("none known: %q, want %q", got, want)
	}
}
