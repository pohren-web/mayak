package auth

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A8 (attack review 2026-11-12): checking a name or address never seen adds
// nothing; only failures do.
func TestBlockedAddsNoEntries(t *testing.T) {
	th := NewThrottle()
	for i := 0; i < 10000; i++ {
		th.Blocked(fmt.Sprintf("spray-%d", i), "127.0.0.1")
	}
	if n := len(th.byUser) + len(th.byIP); n != 0 {
		t.Fatalf("Blocked alone left %d entries", n)
	}
	th.Fail("admin", "127.0.0.1")
	th.Blocked("admin", "127.0.0.1")
	if len(th.byUser) != 1 || len(th.byIP) != 1 {
		t.Fatalf("a failure must stay counted: %d users, %d addresses", len(th.byUser), len(th.byIP))
	}
}

// A8: a blocked address is written down once per window, not per request.
func TestFirstRefusalOncePerWindow(t *testing.T) {
	th := &Throttle{Window: 80 * time.Millisecond, PerUser: 2, PerIP: 3, byUser: map[string][]time.Time{}, byIP: map[string][]time.Time{}}
	for i := 0; i < 3; i++ {
		th.Fail(fmt.Sprintf("u%d", i), "10.0.0.1")
	}
	if blocked, _ := th.Blocked("other", "10.0.0.1"); !blocked {
		t.Fatal("the address is over its limit but not blocked")
	}
	if !th.FirstRefusal("other", "10.0.0.1") {
		t.Fatal("the first refusal of a blocked address is not reported")
	}
	for i := 0; i < 100; i++ {
		if th.FirstRefusal(fmt.Sprintf("n%d", i), "10.0.0.1") {
			t.Fatalf("refusal %d of the same blocked address reported again", i+2)
		}
	}
	// a blocked user name from another address is its own block
	th.Fail("admin", "10.0.0.2")
	th.Fail("admin", "10.0.0.2")
	if !th.FirstRefusal("admin", "10.0.0.2") || th.FirstRefusal("ADMIN", "10.0.0.2") {
		t.Fatal("a blocked user name must be reported once (names are case-insensitive)")
	}
	time.Sleep(100 * time.Millisecond) // the window passes
	th.Fail("x", "10.0.0.1")
	th.Fail("y", "10.0.0.1")
	th.Fail("z", "10.0.0.1")
	if !th.FirstRefusal("other", "10.0.0.1") {
		t.Fatal("a new block after the window is not reported")
	}
}

// A10: a known device has a counter of its own; failures elsewhere do not
// block it and its own failures block only it.
func TestKnownDeviceCountedOnItsOwn(t *testing.T) {
	th := &Throttle{Window: time.Minute, PerUser: 3, PerIP: 5, byUser: map[string][]time.Time{}, byIP: map[string][]time.Time{}}
	for i := 0; i < 5; i++ {
		th.Fail("admin", "127.0.0.1")
	}
	if b, _ := th.Blocked("admin", "127.0.0.1"); !b {
		t.Fatal("without a device the name and the address are blocked")
	}
	if b, _ := th.BlockedFrom("ADMIN", "127.0.0.1", "dev1"); b {
		t.Fatal("a known device is blocked by others' failures")
	}
	for i := 0; i < 3; i++ {
		th.FailFrom("admin", "127.0.0.1", "dev1")
	}
	if b, wait := th.BlockedFrom("admin", "127.0.0.1", "dev1"); !b || wait <= 0 {
		t.Fatal("a device's own failures do not block it")
	}
	if b, _ := th.BlockedFrom("admin", "127.0.0.1", "dev2"); b {
		t.Fatal("one device's failures block another")
	}
	th.SuccessFrom("admin", "dev1")
	if b, _ := th.BlockedFrom("admin", "127.0.0.1", "dev1"); b {
		t.Fatal("a success does not forget the device's failures")
	}
}

func TestDeviceCookie(t *testing.T) {
	s := &Service{DeviceKey: DeviceKey([]byte("0123456789abcdef0123456789abcdef"))}
	v := s.NewDevice("Admin")
	id := s.Device("admin", v)
	if id == "" {
		t.Fatal("a device cookie is not accepted for its user (names are case-insensitive)")
	}
	if s.Device("olga", v) != "" {
		t.Fatal("a device cookie is accepted for another user")
	}
	other := &Service{DeviceKey: DeviceKey([]byte("another key, another installation"))}
	if other.Device("admin", v) != "" {
		t.Fatal("a device cookie is accepted under another key")
	}
	for _, bad := range []string{"", "x", v[:len(v)-1], v + "A", strings.Repeat("A", 43)} {
		if s.Device("admin", bad) != "" {
			t.Fatalf("%q accepted", bad)
		}
	}
	if (&Service{}).NewDevice("admin") != "" {
		t.Fatal("a device cookie without a key")
	}
}
