package locate

// Fuzz test of the search (queue 132): whatever is typed and whatever the
// tables of the routers hold.

import (
	"testing"

	"mayak/internal/routeros"
)

func FuzzFind(f *testing.F) {
	f.Add("02:00:00:00:00:01", "mac-address=02:00:00:00:00:01;on-interface=ether1;address=10.0.0.5", "02:00:00:00:00:01")
	f.Add("10.0.0.5", "active-address=10.0.0.5;active-mac-address=020000000001;host-name=pc", "pc")
	f.Add("%_\\", "address=10.0.0.5/99;mac-address=1", "")
	f.Fuzz(func(t *testing.T, typed, table, name string) {
		q, ok := Parse(typed)
		if !ok {
			return
		}
		recs := routeros.ParseAsValue(table)
		if len(recs) > 200 {
			return
		}
		r := Router{DeviceID: 1, Name: name, Leases: recs, ARP: recs, Hosts: recs, Own: []string{name}, Stations: []Station{{MAC: name, Name: table}},
			Neighbors: []Neighbor{{MAC: name, Name: table, Interface: "ether1"}}}
		out, _ := Find(q, []Router{r, {DeviceID: 2, Hosts: recs}})
		if len(out) > MaxResults {
			t.Fatalf("%d results", len(out))
		}
	})
}
