package poller

import (
	"reflect"
	"testing"

	"mayak/internal/fleet"
)

// SPEC M17.2: down, up and a new address are told once, between two polls;
// an interface that only now became an uplink tells nothing.
func TestUplinkChanges(t *testing.T) {
	first := []fleet.IfaceSnap{
		{Name: "ether1", Uplink: true, Running: true, Addresses: []string{"198.51.100.2/30"}},
		{Name: "lte1", Uplink: true, Running: true, Addresses: []string{"10.1.1.1/24", "10.2.2.2/24"}},
		{Name: "ether2", Running: true},
	}
	before := uplinkStates(first)
	next := []fleet.IfaceSnap{
		{Name: "ether1", Uplink: true, Running: false, Comment: "WAN"},
		{Name: "lte1", Uplink: true, Running: true, Addresses: []string{"10.2.2.2/24", "10.1.1.9/24"}},
		{Name: "ether2", Uplink: true, Running: false}, // picked since: no event
	}
	got := uplinkChanges(before, next)
	want := []UplinkChange{
		{Interface: "ether1", Comment: "WAN", State: "down", Addresses: []string{}, Before: []string{"198.51.100.2/30"}},
		{Interface: "lte1", State: "address", Addresses: []string{"10.2.2.2/24", "10.1.1.9/24"}, Before: []string{"10.1.1.1/24", "10.2.2.2/24"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("\n got %+v\nwant %+v", got, want)
	}
	if c := uplinkChanges(uplinkStates(next), first); len(c) != 2 || c[0].State != "up" || c[0].Interface != "ether1" || c[1].State != "address" {
		t.Fatalf("back up: %+v", c)
	}
	// the same addresses in another order, or addresses not read: no change
	same := []fleet.IfaceSnap{{Name: "lte1", Uplink: true, Running: true, Addresses: []string{"10.1.1.9/24", "10.2.2.2/24"}}}
	if c := uplinkChanges(uplinkStates(next), same); len(c) != 0 {
		t.Fatalf("reordered addresses: %+v", c)
	}
	unread := []fleet.IfaceSnap{{Name: "lte1", Uplink: true, Running: true}}
	if c := uplinkChanges(uplinkStates(next), unread); len(c) != 0 {
		t.Fatalf("addresses not read: %+v", c)
	}
	// disabled counts as down
	off := []fleet.IfaceSnap{{Name: "lte1", Uplink: true, Running: true, Disabled: true}}
	if c := uplinkChanges(uplinkStates(next), off); len(c) != 1 || c[0].State != "down" {
		t.Fatalf("disabled: %+v", c)
	}
}

// Queue 42: a running uplink at another speed than the last one read tells
// the speed once, lower or higher; a speed not read yet tells nothing; a
// link that comes back at another speed tells up, then the speed (the last
// speed is kept while it is down); 1Gbps and 1G are the same speed.
func TestUplinkSpeedChanges(t *testing.T) {
	gig := []fleet.IfaceSnap{{Name: "ether1", Uplink: true, Running: true, Speed: "1Gbps", Comment: "ISP"}}
	st := nextUplinkStates(nil, gig)
	slow := []fleet.IfaceSnap{{Name: "ether1", Uplink: true, Running: true, Speed: "100Mbps", Comment: "ISP"}}
	c := uplinkChanges(st, slow)
	if len(c) != 1 || c[0].State != "speed" || c[0].From != "1Gbps" || c[0].To != "100Mbps" || !c[0].Slower || c[0].Comment != "ISP" {
		t.Fatalf("1G -> 100M: %+v", c)
	}
	st = nextUplinkStates(st, slow)
	if c := uplinkChanges(st, gig); len(c) != 1 || c[0].Slower || c[0].To != "1Gbps" {
		t.Fatalf("100M -> 1G: %+v", c)
	}
	unread := []fleet.IfaceSnap{{Name: "ether1", Uplink: true, Running: true}}
	if c := uplinkChanges(st, unread); len(c) != 0 {
		t.Fatalf("speed not read: %+v", c)
	}
	st = nextUplinkStates(st, unread)
	if st["ether1"].speed != "100Mbps" {
		t.Fatalf("an unread speed keeps the last one: %+v", st)
	}
	down := []fleet.IfaceSnap{{Name: "ether1", Uplink: true, Running: false}}
	if c := uplinkChanges(st, down); len(c) != 1 || c[0].State != "down" {
		t.Fatalf("down: %+v", c)
	}
	st = nextUplinkStates(st, down)
	c = uplinkChanges(st, gig)
	if len(c) != 2 || c[0].State != "up" || c[1].State != "speed" || c[1].From != "100Mbps" || c[1].To != "1Gbps" {
		t.Fatalf("back at another speed: %+v", c)
	}
	same := []fleet.IfaceSnap{{Name: "ether1", Uplink: true, Running: true, Speed: "1G"}}
	if c := uplinkChanges(nextUplinkStates(st, gig), same); len(c) != 0 {
		t.Fatalf("1Gbps and 1G: %+v", c)
	}
	// a port that is no uplink tells nothing
	lan := []fleet.IfaceSnap{{Name: "ether2", Running: true, Speed: "1Gbps"}}
	if c := uplinkChanges(nextUplinkStates(nil, lan), []fleet.IfaceSnap{{Name: "ether2", Running: true, Speed: "10Mbps"}}); len(c) != 0 {
		t.Fatalf("a LAN port: %+v", c)
	}
}
