package syslog

import (
	"context"
	"testing"
)

// Queue 203: two routers of different sites have the same inside address on a
// bridge. The log that comes from it is of the one Mayak reaches there; from
// the day the second was added it belonged to nobody. When Mayak reaches both
// there, or neither, nobody is guessed.
func TestSharedAddressIsOfTheOneReachedThere(t *testing.T) {
	st, r := dnsFixture(t)
	addNamed(t, st, "gateway", "192.0.2.254")
	addNamed(t, st, "far", "198.51.100.7")
	for _, addr := range []string{"192.0.2.254", "10.9.9.1"} {
		if _, err := st.DB.Exec("INSERT INTO device_addresses (device_id, address) SELECT id, ? FROM devices", addr); err != nil {
			t.Fatal(err)
		}
	}
	who := func(src, host string) string {
		t.Helper()
		r.refresh(context.Background())
		d, byAddr := r.attribute(src, host)
		if d == nil {
			if byAddr {
				t.Error("nobody, but by the address")
			}
			return ""
		}
		if !byAddr {
			t.Errorf("%s: not by its address", d.Name)
		}
		return d.Name
	}
	for _, c := range [][3]string{
		{"192.0.2.254", "", "gateway"},
		{"192.0.2.254", "its-identity", "gateway"}, // RouterOS writes the identity, not the name in Mayak
		{"192.0.2.254", "far", "far"},              // the name decides first, as before
		{"10.9.9.1", "", ""},                       // both have it, Mayak reaches neither there
	} {
		if got := who(c[0], c[1]); got != c[2] {
			t.Errorf("%s from %s: %q, want %q", c[1], c[0], got, c[2])
		}
	}
	addNamed(t, st, "twin", "192.0.2.254")
	if got := who("192.0.2.254", ""); got != "" {
		t.Errorf("two reached at one address: %q", got)
	}
}
