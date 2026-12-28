package api

import (
	"testing"
	"time"
)

// SPEC M3.8: at most liveMaxDevices routers watched at once; a page closed
// for liveWatchFor frees its place.
func TestLiveWatchCap(t *testing.T) {
	var lw liveWatch
	now := time.Now()
	for i := int64(1); i <= liveMaxDevices; i++ {
		if lw.state(i, now) == nil {
			t.Fatalf("device %d refused below the cap", i)
		}
	}
	if lw.state(999, now) != nil {
		t.Fatal("one more than the cap was let in")
	}
	if lw.state(1, now) == nil {
		t.Fatal("a device already watched was refused")
	}
	later := now.Add(liveWatchFor + time.Second)
	lw.state(1, later.Add(-time.Second)) // device 1 is still asked for
	if lw.state(999, later) == nil {
		t.Fatal("closed pages did not free their places")
	}
	if len(lw.devices) != 2 {
		t.Fatalf("%d devices kept, want 1 and 999", len(lw.devices))
	}
}
