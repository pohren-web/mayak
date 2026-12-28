package api

import (
	"slices"
	"testing"
	"time"
)

func TestSignInWatch(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	w := &signInWatch{now: func() time.Time { return now }}
	tick := func(d time.Duration) { now = now.Add(d) }

	// four are not enough; the fifth tells, with the accounts and a count of the unknown names
	for i, name := range []string{"admin", "Secret-Typed-Here", "admin", "ops"} {
		if got := w.fail("203.0.113.7", name, name != "Secret-Typed-Here", 5); got != nil {
			t.Fatalf("try %d told", i+1)
		}
		tick(time.Minute)
	}
	got := w.fail("203.0.113.7", "admin", true, 5)
	if got == nil || len(got.at) != 5 || !slices.Equal(got.accounts, []string{"admin", "ops"}) || got.unknown != 1 {
		t.Fatalf("fifth: %+v", got)
	}
	// told once per window
	for i := 0; i < 10; i++ {
		if w.fail("203.0.113.7", "admin", true, 5) != nil {
			t.Fatal("told twice within 15 minutes")
		}
	}
	// another address has its own count
	if w.fail("198.51.100.1", "admin", true, 5) != nil {
		t.Fatal("one failure of another address told")
	}
	// after the window it may tell again, counting only recent tries
	tick(16 * time.Minute)
	for i := 0; i < 4; i++ {
		if w.fail("203.0.113.7", "root", true, 5) != nil {
			t.Fatal("old tries counted after the window")
		}
	}
	if g := w.fail("203.0.113.7", "root", true, 5); g == nil || !slices.Equal(g.accounts, []string{"root"}) {
		t.Fatalf("after the window: %+v", g)
	}
	// 0 = off; no address = nothing
	if w.fail("192.0.2.9", "a", true, 0) != nil || w.fail("", "a", true, 1) != nil {
		t.Fatal("off or no address told")
	}
	// quiet addresses are forgotten
	tick(time.Hour)
	w.fail("192.0.2.10", "a", true, 5)
	if _, ok := w.by["198.51.100.1"]; ok {
		t.Fatal("a quiet address kept")
	}
}
