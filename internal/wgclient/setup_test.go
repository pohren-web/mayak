package wgclient

import (
	"net/netip"
	"strings"
	"testing"
)

func TestFreeNetwork(t *testing.T) {
	for _, c := range []struct {
		used []netip.Prefix
		want string
	}{
		{nil, "10.99.0.0/24"},
		{pfx("192.168.1.1/24", "fd00::1/64"), "10.99.0.0/24"},
		{pfx("10.99.0.1/24", "10.99.1.200/30"), "10.99.2.0/24"},
		{pfx("10.99.0.0/16"), "10.100.0.0/24"},
		{pfx("10.0.0.1/8"), ""},
	} {
		got, ok := FreeNetwork(c.used)
		if ok != (c.want != "") || ok && got.String() != c.want {
			t.Errorf("%v: %v %v, want %s", c.used, got, ok, c.want)
		}
	}
	if s := Setup(netip.MustParsePrefix("10.99.2.0/24"), Port); !strings.Contains(s, "address=10.99.2.1/24") || strings.Count(s, "13231") != 2 {
		t.Error(s)
	}
}
