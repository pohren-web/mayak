package poller

import (
	"reflect"
	"testing"

	"mayak/internal/fleet"
)

func TestBGPChanges(t *testing.T) {
	up := func(name, started, uptime string) fleet.BGPSnap {
		return fleet.BGPSnap{Name: name, Established: true, LastStarted: started, Uptime: uptime}
	}
	down := func(name, started string) fleet.BGPSnap { return fleet.BGPSnap{Name: name, LastStarted: started} }
	states := func(c []BGPChange) []string {
		var s []string
		for _, x := range c {
			s = append(s, x.Session.Name+":"+x.State)
		}
		return s
	}
	for _, c := range []struct {
		name        string
		before, now []fleet.BGPSnap
		want        []string
	}{
		{"steady", []fleet.BGPSnap{up("a", "t1", "5m")}, []fleet.BGPSnap{up("a", "t1", "6m")}, nil},
		{"down, still cached", []fleet.BGPSnap{up("a", "t1", "5m")}, []fleet.BGPSnap{down("a", "t1")}, []string{"a:down"}},
		{"down, gone", []fleet.BGPSnap{up("a", "t1", "5m")}, []fleet.BGPSnap{}, []string{"a:down"}},
		{"up again", []fleet.BGPSnap{down("a", "t1")}, []fleet.BGPSnap{up("a", "t2", "1s")}, []string{"a:up"}},
		{"a new session", []fleet.BGPSnap{}, []fleet.BGPSnap{up("b", "t1", "1s")}, []string{"b:up"}},
		{"reset between polls", []fleet.BGPSnap{up("a", "t1", "5m")}, []fleet.BGPSnap{up("a", "t2", "10s")}, []string{"a:reset"}},
		{"reset, no last-started", []fleet.BGPSnap{up("a", "", "5m")}, []fleet.BGPSnap{up("a", "", "10s")}, []string{"a:reset"}},
		{"still down", []fleet.BGPSnap{down("a", "t1")}, []fleet.BGPSnap{down("a", "t1")}, nil},
		{"never up, now cached down", []fleet.BGPSnap{}, []fleet.BGPSnap{down("a", "t1")}, nil},
	} {
		if got := states(bgpChanges(c.before, c.now)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
