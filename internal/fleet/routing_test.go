package fleet

import (
	"context"
	"testing"
)

// SPEC M4.11: routing as last read stays until the next read.
func TestRoutingLastRead(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	id := addDevice(t, s, "r1", nil)
	at(t, "2026-09-01 10:00:00")
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1), Routing: &RoutingSnap{
		V4:   &RouteCountSnap{Total: 5, Active: 4, By: map[string]int{"connect": 3, "static": 2}},
		OSPF: []OSPFNeighborSnap{{Address: "192.0.2.2", State: "Full"}}, IPv6Neighbors: []IPv6NeighborSnap{}}})
	record(t, s, id, Snapshot{Status: "online", CPU: f64(1)}) // not read: kept
	d, err := s.GetDevice(ctx, nil, id)
	if err != nil {
		t.Fatal(err)
	}
	if d.Routing == nil || d.Routing.V4.Total != 5 || d.Routing.V6 != nil || d.Routing.OSPF[0].State != "Full" {
		t.Fatalf("%+v", d.Routing)
	}
	other := addDevice(t, s, "r2", nil)
	if d, _ = s.GetDevice(ctx, nil, other); d.Routing != nil {
		t.Fatal("never read is null")
	}
}
