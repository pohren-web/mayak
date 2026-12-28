package ids

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// Audit D17: a flood of messages that prove nothing lists and tells a
// bounded number of addresses; one message tells of the rest; a trusted
// detection comes through whatever the flood does.
func TestForgedFloodIsBounded(t *testing.T) {
	ctx := context.Background()
	s, st, told := testService(t)
	gw := device(t, st, "gw", "198.18.0.1", "mayak-ro")
	var floods [][2]int
	s.OnFlood = func(more, notListed int) { floods = append(floods, [2]int{more, notListed}) }
	now := time.Now().Add(-2 * time.Hour)
	fail := func(ip string, at time.Time, trusted bool) {
		for range 3 {
			s.ObserveFrom(ctx, gw, at, "login failure for user admin from "+ip+" via ssh", trusted)
		}
	}
	for i := range 500 {
		fail(fmt.Sprintf("198.51.%d.%d", 100+i/250, 1+i%250), now, false)
	}
	list, _ := st.Offenders(ctx, 0)
	if len(list) != floodList || len(*told) != floodTell {
		t.Fatalf("500 forged addresses: %d listed, %d told; want %d and %d", len(list), len(*told), floodList, floodTell)
	}
	if more, dropped, until := s.Flood(); more != 480 || dropped != 400 || !until.Equal(now.Add(time.Hour)) {
		t.Fatalf("the page is told of %d and %d until %v", more, dropped, until)
	}
	fail("203.0.113.9", now, true) // a real attack in the middle of it
	if last := (*told)[len(*told)-1]; last != "203.0.113.9" {
		t.Fatalf("the trusted detection was not told: %v", last)
	}
	// one listed in silence is told when it is proven, once
	fail("198.51.100.90", now, true)
	fail("198.51.100.90", now, true)
	if n := len(*told); n != floodTell+2 || (*told)[n-1] != "198.51.100.90" {
		t.Fatalf("told: %v", *told)
	}
	if len(floods) != 0 {
		t.Fatalf("the summary came before the hour was over: %v", floods)
	}
	// the hour is over: one message; whoever goes on is listed now
	fail("198.51.101.250", now.Add(time.Hour), false)
	if len(floods) != 1 || floods[0] != [2]int{480, 400} {
		t.Fatalf("summary: %v", floods)
	}
	if last := (*told)[len(*told)-1]; last != "198.51.101.250" {
		t.Fatalf("not told in the next hour: %v", last)
	}
	s.flush(ctx) // and a quiet hour says nothing
	if len(floods) != 1 {
		t.Fatalf("summary of a quiet hour: %v", floods)
	}
}

// ... and the addresses counted at a time are bounded; one that keeps
// failing is not pushed out by a flood of others with one failure each.
func TestWindowIsBounded(t *testing.T) {
	w := Window{max: 100}
	now := time.Now()
	real := netip.MustParseAddr("203.0.113.9")
	tripped := false
	for i := range 5000 {
		w.Add(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), 1, "x", "ssh", now, 5, time.Minute)
		if i%100 == 0 && i < 500 {
			for range 1 + min(i, 1)*3 {
				if _, trip := w.Add(real, 1, "x", "ssh", now, 9, time.Minute); trip {
					tripped = true
				}
			}
		}
	}
	if len(w.hits) > 100 || len(w.tipped) > 100 {
		t.Fatalf("%d and %d addresses kept, want at most 100", len(w.hits), len(w.tipped))
	}
	if !tripped {
		t.Error("the address that went on failing was pushed out")
	}
}
