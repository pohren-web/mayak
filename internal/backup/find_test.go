package backup

import (
	"reflect"
	"testing"
)

const exportWrapped = "# 2026-12-22 03:00:00 by RouterOS 7.24.4\r\n# model = X\r\n/ip address\r\nadd address=192.0.2.1/24 comment=\"Main off\\\r\n    ice\" interface=bridge\r\n" +
	"/ip firewall filter\nadd action=accept chain=input \\\n    src-address-list=admins\nadd action=drop chain=input comment=\"ends with \\\\\"\n/ip dns\nset servers=192.0.2.53\n"

func TestStatementsJoinWrappedLines(t *testing.T) {
	want := []Statement{
		{4, "/ip address", `add address=192.0.2.1/24 comment="Main office" interface=bridge`},
		{7, "/ip firewall filter", `add action=accept chain=input src-address-list=admins`},
		{9, "/ip firewall filter", `add action=drop chain=input comment="ends with \\"`},
		{11, "/ip dns", `set servers=192.0.2.53`},
	}
	if got := Statements(exportWrapped); !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	if n := len(Statements("/x\nadd a=\\")); n != 1 { // cut off in the middle of a command
		t.Fatalf("a wrapped last line gave %d commands", n)
	}
}

func TestFind(t *testing.T) {
	for _, c := range []struct {
		q     string
		total int
	}{{"main OFFICE", 1}, {"chain=input", 2}, {"/ip dns set", 1}, {"/ip firewall", 2}, {"address", 2}, {"RouterOS", 0}, {"nothing", 0}} {
		if _, n := Find(exportWrapped, c.q, 10); n != c.total {
			t.Errorf("%q: %d, want %d", c.q, n, c.total)
		}
	}
	if hits, n := Find(exportWrapped, "add", 1); len(hits) != 1 || n != 3 {
		t.Errorf("limit 1: %d hits of %d", len(hits), n)
	}
}
