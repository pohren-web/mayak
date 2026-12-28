package fleet

import (
	"reflect"
	"testing"
)

func TestPortLabelMismatch(t *testing.T) {
	known := []string{"core-sw", "sw-1", "sw-12", "ap-hall", "gw", "Office-GW"}
	for _, c := range []struct {
		comment   string
		neighbors []string
		want      []string
	}{
		{"to core-sw", []string{"core-sw"}, nil},                         // what is there
		{"to CORE-SW port 24", []string{"core-sw"}, nil},                 // any case
		{"to core-sw", []string{"ap-hall"}, []string{"core-sw"}},         // moved
		{"uplink sw-12", []string{"sw-1"}, []string{"sw-12"}},            // sw-1 is not inside sw-12
		{"uplink sw-1.", []string{"sw-12"}, []string{"sw-1"}},            // a full stop ends a word
		{"to sw-1 / ap-hall", []string{"ap-hall"}, nil},                  // one of the named is there
		{"printer room 3", []string{"ap-hall"}, nil},                     // names no device
		{"gw link", []string{"ap-hall"}, nil},                            // too short to be told apart
		{"to office-gw", []string{"core-sw"}, []string{"Office-GW"}},     // the name as known
		{"to unmanaged-sw, then core-sw", []string{"unmanaged-sw"}, nil}, // a neighbour named, though not a fleet device
		{"self: edge-r", []string{"ap-hall"}, nil},                       // its own name is not a label of a port
	} {
		got := Mismatch(c.comment, "edge-r", c.neighbors, append(known, "edge-r"))
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("Mismatch(%q, %v) = %v, want %v", c.comment, c.neighbors, got, c.want)
		}
	}
}
