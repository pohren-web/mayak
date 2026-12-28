package poller

import (
	"reflect"
	"testing"

	"mayak/internal/fleet"
)

// Queue 90: a watched port is compared with what is stored, so what happened
// while Mayak was stopped is told; one gone or switched off counts as down.
func TestPortChanges(t *testing.T) {
	stored := map[string]fleet.IfaceSnap{
		"ether1": {Name: "ether1", Running: true, Comment: "ISP", Uplink: true},
		"ether2": {Name: "ether2", Running: true, Comment: "switch"},
		"ether3": {Name: "ether3"},
		"lte1":   {Name: "lte1", Running: true, Comment: "spare"},
	}
	list := func(xs ...fleet.IfaceSnap) []fleet.IfaceSnap { return xs }
	for _, c := range []struct {
		name    string
		watched []string
		before  map[string]fleet.IfaceSnap
		now     []fleet.IfaceSnap
		want    []PortChange
	}{
		{"nothing changed", []string{"ether2", "ether3"}, stored, list(fleet.IfaceSnap{Name: "ether2", Running: true}, fleet.IfaceSnap{Name: "ether3"}), nil},
		{"down", []string{"ether2"}, stored, list(fleet.IfaceSnap{Name: "ether2", Comment: "switch"}), []PortChange{{Interface: "ether2", Comment: "switch"}}},
		{"up", []string{"ether3"}, stored, list(fleet.IfaceSnap{Name: "ether3", Running: true}), []PortChange{{Interface: "ether3", Up: true}}},
		{"switched off", []string{"ether2"}, stored, list(fleet.IfaceSnap{Name: "ether2", Disabled: true}), []PortChange{{Interface: "ether2", Disabled: true}}},
		{"gone: named by what was stored", []string{"lte1"}, stored, list(fleet.IfaceSnap{Name: "ether2", Running: true}), []PortChange{{Interface: "lte1", Comment: "spare", Gone: true}}},
		{"still gone", []string{"lte9"}, stored, list(fleet.IfaceSnap{Name: "ether2", Running: true}), nil},
		{"back", []string{"lte9"}, stored, list(fleet.IfaceSnap{Name: "lte9", Running: true}), []PortChange{{Interface: "lte9", Up: true}}},
		{"an uplink says so", []string{"ether1"}, stored, list(fleet.IfaceSnap{Name: "ether1", Uplink: true}), []PortChange{{Interface: "ether1", Uplink: true}}},
		{"not watched", nil, stored, list(fleet.IfaceSnap{Name: "ether2"}), nil},
		{"the first read of a router", []string{"ether2"}, nil, list(fleet.IfaceSnap{Name: "ether2"}), nil},
		{"no interface in the answer at all", []string{"ether2"}, stored, nil, nil},
	} {
		if got := portChanges(c.watched, c.before, c.now); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}
