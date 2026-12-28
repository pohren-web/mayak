package api

import "testing"

// Queue 196, 199: the least important first: inside before what leads outside,
// few before many, what does not answer last; and nobody before what it powers.
func TestHandOrder(t *testing.T) {
	rows := []handRow{
		{ID: 1, Name: "a-big-gw", Status: "online", Gateway: true, Depend: 300}, {ID: 2, Name: "sw", Status: "online", Depend: 20}, {ID: 3, Name: "ap", Status: "online", Depend: 4},
		{ID: 4, Name: "small-gw", Status: "online", Gateway: true, Depend: 7}, {ID: 5, Name: "a-lost", Status: "offline"}, {ID: 6, Name: "small-a", Status: "online", Gateway: true, Depend: 7},
	}
	names := func(by map[int64]int64) (s string) {
		for _, r := range handOrder(append([]handRow{}, rows...), by) {
			s += r.Name + " "
		}
		return s
	}
	if got := names(nil); got != "ap sw small-a small-gw a-big-gw a-lost " {
		t.Error(got)
	}
	got := names(map[int64]int64{2: 3}) // the point powers the switch, odd as it is: the switch first
	if got != "sw ap small-a small-gw a-big-gw a-lost " {
		t.Error(got)
	}
	if handOrder([]handRow{}, nil) == nil {
		t.Error("an empty list is a list")
	}
}
