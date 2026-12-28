package geoip

// Fuzz test of the country table (queue 132): a file from the internet.

import (
	"net/netip"
	"strings"
	"testing"
)

func FuzzTable(f *testing.F) {
	was := MinRanges
	MinRanges = 1
	f.Cleanup(func() { MinRanges = was })
	f.Add("1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.3.255,CN\n2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP\n", "1.0.0.7")
	f.Add("0.0.0.0,255.255.255.255,ZZ\n::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,US\n", "::1")
	f.Add("\x1f\x8b\x08\x00", "")
	f.Fuzz(func(t *testing.T, table, address string) {
		db, err := Parse(strings.NewReader(table))
		if err != nil {
			return
		}
		if a, err := netip.ParseAddr(address); err == nil {
			db.Country(a)
		}
		for _, c := range db.Codes() {
			for _, p := range db.Prefixes(c, true, true) {
				if got := db.Country(p.Addr()); got != c {
					t.Fatalf("%s is of %s, %s says the table", p, c, got)
				}
			}
		}
	})
}
