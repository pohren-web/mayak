package fleet

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"mayak/internal/auth"
)

// Queue 90: only interfaces the router has can be watched; one that is gone
// stays chosen and does not run; one no longer chosen is not known.
func TestWatchPorts(t *testing.T) {
	s := testStore(t)
	ctx, u := context.Background(), &auth.User{Role: "superadmin"}
	id := addDevice(t, s, "r1", nil)
	if _, err := s.DB.Exec("UPDATE devices SET enabled=1 WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	poll := func(list ...IfaceSnap) {
		t.Helper()
		if ok, err := s.RecordPoll(ctx, Target{ID: id}, Snapshot{Status: "online", Interfaces: list}); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	check := func(name string, running, known bool) {
		t.Helper()
		if r, k := s.PortRunning(ctx, id, name); r != running || k != known {
			t.Errorf("%s: running %v known %v, want %v %v", name, r, k, running, known)
		}
	}
	poll(IfaceSnap{Name: "ether1", Running: true}, IfaceSnap{Name: "ether2", Running: true, Disabled: true}, IfaceSnap{Name: "ether3", Running: true})
	if _, err := s.WatchPorts(ctx, u, id, []string{"ether9"}); err == nil {
		t.Error("an interface the router does not have is watched")
	}
	if got, err := s.WatchPorts(ctx, u, id, []string{"ether3", "ether2", "ether3"}); err != nil || !reflect.DeepEqual(got, []string{"ether3", "ether2"}) {
		t.Fatal(got, err)
	}
	if ts, err := s.PollTargets(ctx); err != nil || !reflect.DeepEqual(ts[0].Ports, []string{"ether3", "ether2"}) {
		t.Fatal(ts, err)
	}
	check("ether3", true, true)
	check("ether2", false, true)
	check("ether1", false, false) // runs, but nobody watches it
	poll(IfaceSnap{Name: "ether1", Running: true})
	check("ether3", false, true) // gone from the router
	if got, err := s.WatchPorts(ctx, u, id, []string{"ether3"}); err != nil || len(got) != 1 {
		t.Error("one that is gone cannot stay chosen:", got, err)
	}
	if d, err := s.DeviceDetail(ctx, u, id); err != nil || !reflect.DeepEqual(d.WatchedPorts, []string{"ether3"}) {
		t.Error(d, err)
	}
	if got, err := s.WatchPorts(ctx, u, id, []string{}); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	check("ether3", false, false)
	many, names := []IfaceSnap{}, []string{}
	for i := range MaxWatchedPorts + 1 {
		n := fmt.Sprintf("vlan%d", i)
		many, names = append(many, IfaceSnap{Name: n}), append(names, n)
	}
	poll(many...)
	if _, err := s.WatchPorts(ctx, u, id, names); err == nil {
		t.Error("more than the limit are watched")
	}
	if _, err := s.WatchPorts(ctx, u, id, names[1:]); err != nil {
		t.Error(err)
	}
}
