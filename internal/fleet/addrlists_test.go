package fleet

import (
	"maps"
	"testing"
)

// SPEC M17.6: a device's own list limits over the global ones; 0 stops a list there.
func TestListLimits(t *testing.T) {
	global := map[string]int{"mayak-blocklist": 500, "ddos": 1000}
	own := map[string]int{"cpu": 90, "addrlist:ddos": 0, "addrlist:port-scan": 50, "addrlist:mayak-blocklist": 2000}
	got := ListLimits(own, global)
	want := map[string]int{"mayak-blocklist": 2000, "port-scan": 50}
	if !maps.Equal(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
	if !maps.Equal(ListLimits(nil, global), global) || len(ListLimits(own, nil)) != 2 {
		t.Fatal("no own limits: the global ones; no global ones: its own")
	}
	if global["ddos"] != 1000 {
		t.Fatal("the global limits changed")
	}
}
