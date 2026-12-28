package ids

// The independent check of automatic blocking (queue 85,
// the review of 2026-12-23): V1-V10, one test each.

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mayak/internal/routeros"
)

func results(s *Service, ip string) []string {
	all, _ := s.Store.BlockRows(context.Background())
	var out []string
	for _, r := range all[ip] {
		out = append(out, r.Action+":"+r.Error)
	}
	return out
}

func (e *fakeExec) count(part string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, r := range e.runs {
		if strings.Contains(r, part) {
			n++
		}
	}
	return n
}

func failsOn(s *Service, id int64, ip string, n int) {
	for range n {
		s.Observe(context.Background(), id, time.Now(), "login failure for user admin from "+ip+" via ssh")
	}
}

// V1: an address that came on the whitelist while a router was off is taken
// off that router when it is back - after a restart and the pruning, too.
func TestV1AReleaseWaitsForARouterThatIsOff(t *testing.T) {
	ctx := context.Background()
	s, st, ex, _, stop := autoService(t, 20, func(s *Service) { s.RetryEvery = 30 * time.Millisecond })
	a := device(t, st, "ok-a", "198.18.0.1", "mayak-ro")
	optIn(t, st, a)
	const ip = "203.0.113.9"
	failsOn(s, a, ip, 3)
	waitUntil(t, "blocked", func() bool { return reflect.DeepEqual(results(s, ip), []string{"block:"}) })
	if _, err := st.DB.Exec("UPDATE devices SET status='offline' WHERE id=?", a); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddWhitelist(ctx, ip+"/32", "it is me"); err != nil {
		t.Fatal(err)
	}
	s.Reload(ctx)
	waitUntil(t, "the release tried", func() bool {
		r := results(s, ip)
		return len(r) == 1 && strings.HasPrefix(r[0], "release:deferred: offline")
	})
	stop()
	if err := st.PruneOffenders(ctx, time.Now().Add(-30*24*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec("UPDATE devices SET status='online' WHERE id=?", a); err != nil {
		t.Fatal(err)
	}
	again := &Service{Store: st, Config: s.Config, Logins: s.Logins, Blocker: s.Blocker, Every: 30 * time.Millisecond}
	c2, stop2 := context.WithCancel(ctx)
	defer stop2()
	go again.Run(c2)
	// the first round of Run prunes, too: once released, the row may be gone already
	waitUntil(t, "released", func() bool {
		r := results(s, ip)
		return ex.count(ip) >= 2 && (r == nil || reflect.DeepEqual(r, []string{"release:"}))
	})
	if n := ex.count(ip); n != 2 {
		t.Errorf("%d writes, want the block and the release", n)
	}
	// nothing is held any more: the next pruning drops the row
	if err := st.PruneOffenders(ctx, time.Now().Add(-30*24*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if r := results(s, ip); r != nil {
		t.Errorf("kept %q", r)
	}
}

// V2: every address of the fleet's own routers is never counted: the ones of
// their interfaces, the second address, and what their names resolve to.
func TestV2TheFleetsOwnAddresses(t *testing.T) {
	ctx := context.Background()
	s, st, ex, _, _ := autoService(t, 20, func(s *Service) {
		s.Every = 30 * time.Millisecond
		s.Lookup = func(_ context.Context, host string) ([]string, error) {
			if host == "branch2.example.net" {
				return []string{"203.0.113.23", "2001:db8:9::1"}, nil
			}
			return nil, errors.New("no such host")
		}
		device(t, s.Store, "ok-named", "branch2.example.net", "mayak-ro")
	})
	a := device(t, st, "ok-a", "198.18.0.1", "mayak-ro")
	branch := device(t, st, "ok-branch", "10.8.0.2", "mayak-ro") // managed over a tunnel
	optIn(t, st, a)
	failsOn(s, a, "203.0.113.24", 3) // blocked first, a router's by the next poll
	waitUntil(t, "blocked", func() bool { return ex.count("203.0.113.24") == 1 })
	if _, err := st.DB.Exec("INSERT INTO device_addresses (device_id, address) VALUES (?, '203.0.113.20'), (?, '203.0.113.24')", branch, branch); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec("UPDATE devices SET host2='203.0.113.22' WHERE id=?", branch); err != nil {
		t.Fatal(err)
	}
	s.DevicesChanged()
	waitUntil(t, "released, as it is a router's own", func() bool { return reflect.DeepEqual(results(s, "203.0.113.24"), []string{"release:"}) })
	waitUntil(t, "the name resolved", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return len(s.resolved["branch2.example.net"]) == 2 })
	for _, ip := range []string{"203.0.113.20", "203.0.113.22", "203.0.113.23", "2001:db8:9::1"} {
		failsOn(s, a, ip, 3)
	}
	failsOn(s, a, "203.0.113.99", 3) // a stranger, after them
	waitUntil(t, "the stranger blocked", func() bool { return ex.count("203.0.113.99") == 1 })
	list, _ := st.Offenders(ctx, time.Now().UnixMilli())
	if len(list) != 1 || list[0].IP != "203.0.113.99" {
		t.Errorf("listed %+v", list)
	}
}

// V3: who attacks without a pause is looked at again when nothing came of the
// first look, and when the mode is switched on.
func TestV3ASteadyAttackerIsLookedAtAgain(t *testing.T) {
	const ip = "203.0.113.9"
	for _, kind := range []string{"one timeout", "switched on during the attack", "one of the routers unreadable"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			var reads atomic.Int32
			var bad atomic.Int64
			var auto atomic.Bool
			auto.Store(kind != "switched on during the attack")
			s, st, ex, _, _ := autoService(t, 20, func(s *Service) {
				s.AskAgain = 100 * time.Millisecond
				cfg := s.Config
				s.Config = func() Config {
					c := cfg()
					if !auto.Load() {
						c.Mode = "audit"
					}
					return c
				}
				h := honest(s)
				s.Logins = func(ctx context.Context, id int64) ([]routeros.LoginRecord, error) {
					if n := reads.Add(1); kind == "one timeout" && n == 1 || id == bad.Load() {
						return nil, errors.New("timeout")
					}
					return h(ctx, id)
				}
			})
			a := device(t, st, "ok-a", "198.18.0.1", "mayak-ro")
			b := device(t, st, "ok-b", "198.18.0.2", "mayak-ro")
			if kind == "one of the routers unreadable" {
				bad.Store(b)
			}
			optIn(t, st, a, b)
			s.Reload(ctx) // as the page does: the worker may have read the routers before
			failsOn(s, a, ip, 1)
			failsOn(s, b, ip, 1)
			failsOn(s, a, ip, 1)
			waitUntil(t, "the first look", func() bool { return reads.Load() > 0 })
			time.Sleep(50 * time.Millisecond)
			if n := ex.count(ip); n != 0 {
				t.Fatalf("%d writes already", n)
			}
			if !auto.Load() {
				auto.Store(true)
				s.ModeSet(ctx)
			}
			waitUntil(t, "blocked on both", func() bool { failsOn(s, a, ip, 1); return ex.count(ip) == 2 })
			hours, _ := st.OffenderHours(ctx, 0)
			reported := 0
			for _, h := range hours {
				reported += h.Reported
			}
			if reported != 1 {
				t.Errorf("counted %d times as reported", reported)
			}
		})
	}
}

// V3, the measurement: one that goes on for a week is confirmed at every new
// listing, as auto mode would block it each time.
func TestV3EveryListingIsCounted(t *testing.T) {
	s, st, _ := testService(t)
	a := device(t, st, "gw-a", "198.18.0.1", "mayak-ro")
	t0 := time.Now()
	for m := range 7 * 24 * 30 { // every other minute for a week
		s.Observe(context.Background(), a, t0.Add(time.Duration(2*m)*time.Minute), "login failure for user admin from 203.0.113.9 via ssh")
	}
	if n := numbers(t, st); n[0] != 3 || n[1] != 3 {
		t.Errorf("listed %d times, reported %d; want 3 and 3 (72 hours each)", n[0], n[1])
	}
}

// V4: Mayak's own address is never blocked where the router's log shows its
// login, and a router that does not show it cannot name an attacker.
func TestV4MayaksOwnAddressInTheLogJustRead(t *testing.T) {
	ctx := context.Background()
	const nat = "203.0.113.50"
	var shows atomic.Bool
	s, st, ex, _, _ := autoService(t, 20, func(s *Service) {
		s.AskAgain = 50 * time.Millisecond
		s.OwnLogin = func(context.Context, int64, string, time.Time) bool { return true }
		s.Logins = func(context.Context, int64) ([]routeros.LoginRecord, error) {
			list := append(failuresOf(nat, 3, time.Second, 0), failuresOf("203.0.113.51", 3, time.Second, 0)...)
			if shows.Load() {
				list = append(list, routeros.LoginRecord{Age: time.Hour, Success: true, Src: netip.MustParseAddr(nat), User: "mayak-ro", Via: "ssh"})
			}
			return list, nil
		}
	})
	a := device(t, st, "ok-remote", "198.18.0.1", "mayak-ro")
	optIn(t, st, a)
	if _, err := st.DB.Exec("UPDATE ids_heard SET own_at=NULL, own_ip=NULL"); err != nil {
		t.Fatal(err)
	}
	failsOn(s, a, "203.0.113.51", 3)
	waitUntil(t, "said why", func() bool { return len(activity(t, st, "ids-unconfirmed")) == 1 })
	if said := activity(t, st, "ids-unconfirmed")[0]; !strings.Contains(said, "Mayak's own address on this router is not known yet") {
		t.Error(said)
	}
	shows.Store(true)
	failsOn(s, a, nat, 3) // a colleague behind the same NAT
	waitUntil(t, "learned from the log", func() bool { return strings.Contains(strings.Join(s.Learned(), " "), nat) })
	waitUntil(t, "the attacker blocked, as the address is known now", func() bool { failsOn(s, a, "203.0.113.51", 1); return ex.count("203.0.113.51") == 1 })
	if n := ex.count(nat); n != 0 {
		t.Errorf("Mayak's own address written to %d routers", n)
	}
	heard, _ := st.HeardAll(ctx)
	if h := heard[a]; h.OwnIP != nat {
		t.Errorf("%+v", h)
	}
}

// ... also where Mayak has no record of that login any more.
func TestV4AnOldLoginOfMayakStopsTheBlock(t *testing.T) {
	const nat = "203.0.113.50"
	s, st, ex, _, _ := autoService(t, 20, func(s *Service) {
		s.Logins = func(context.Context, int64) ([]routeros.LoginRecord, error) {
			return append(failuresOf(nat, 3, time.Second, 0), routeros.LoginRecord{Age: 90 * time.Hour, Success: true, Src: netip.MustParseAddr(nat), User: "mayak-ro", Via: "ssh"}), nil
		}
	})
	a := device(t, st, "ok-remote", "198.18.0.1", "mayak-ro")
	optIn(t, st, a)
	failsOn(s, a, nat, 3)
	waitUntil(t, "said why", func() bool { return len(activity(t, st, "ids-unconfirmed")) == 1 })
	if said := activity(t, st, "ids-unconfirmed")[0]; !strings.Contains(said, "Mayak itself logged in to ok-remote from this address") || ex.count(nat) != 0 {
		t.Errorf("%s; %d writes", said, ex.count(nat))
	}
}

// V5: the word of a device nobody of all sites stands behind blocks nowhere,
// and its log is not even read.
func TestV5AnotherSitesDeviceNamesNobody(t *testing.T) {
	ctx := context.Background()
	const ip = "203.0.113.77"
	var reads atomic.Int32
	s, st, ex, _, _ := autoService(t, 20, func(s *Service) {
		s.AskAgain = 50 * time.Millisecond
		h := honest(s)
		s.Logins = func(ctx context.Context, id int64) ([]routeros.LoginRecord, error) { reads.Add(1); return h(ctx, id) }
	})
	hq := device(t, st, "ok-hq", "198.18.0.1", "mayak-ro")
	optIn(t, st, hq)
	mine := device(t, st, "mine", "198.18.0.7", "mayak-ro")
	if err := st.SetIDSSource(ctx, []int64{mine}, false); err != nil {
		t.Fatal(err)
	}
	failsOn(s, mine, ip, 5)
	waitUntil(t, "said why", func() bool { return len(activity(t, st, "ids-unconfirmed")) == 1 })
	if ex.count(ip) != 0 || reads.Load() != 0 {
		t.Fatalf("%d writes, %d readings", ex.count(ip), reads.Load())
	}
	if err := st.SetIDSSource(ctx, []int64{mine}, true); err != nil {
		t.Fatal(err)
	}
	s.Reload(ctx)
	waitUntil(t, "allowed: blocked", func() bool { failsOn(s, mine, ip, 1); return ex.count(ip) == 1 })
}

// V6: a reading does not end with the browser tab that asked for it.
func TestV6AClosedTabDoesNotSpoilTheReading(t *testing.T) {
	ctx := context.Background()
	s, st, _ := testService(t)
	a := device(t, st, "gw-a", "198.18.0.1", "mayak-ro")
	begun, goOn := make(chan struct{}), make(chan struct{})
	var once sync.Once
	s.Logins = func(ctx context.Context, _ int64) ([]routeros.LoginRecord, error) {
		once.Do(func() { close(begun); <-goOn })
		return failuresOf("203.0.113.9", 3, time.Second, 0), ctx.Err()
	}
	req, cancel := context.WithCancel(ctx)
	asked := time.Now()
	time.Sleep(20 * time.Millisecond)
	go s.AskLog(req, a)
	<-begun
	cancel()
	go func() { time.Sleep(50 * time.Millisecond); close(goOn) }()
	if why := s.inTheirLogs(ctx, job{ip: netip.MustParseAddr("203.0.113.9"), devices: []int64{a}, asked: asked, from: asked.Add(-10 * time.Minute)}); why != "" {
		t.Error(why)
	}
}

// V8: an IPv4 network written as IPv6 covers the IPv4 network.
func TestV8AMappedWhitelistEntry(t *testing.T) {
	p, err := ParseCIDR("::ffff:203.0.113.0/120")
	if err != nil || p.String() != "203.0.113.0/24" {
		t.Errorf("%v %v", p, err)
	}
	for _, bad := range []string{"::ffff:0.0.0.0/90", "::ffff:203.0.113.5/120", "::ffff:1.0.0.0/100"} {
		if p, err := ParseCIDR(bad); err == nil {
			t.Errorf("%s: accepted as %s", bad, p)
		}
	}
}

// V9: a router chosen to block later gets the addresses blocked by then.
func TestV9ARouterChosenLater(t *testing.T) {
	s, st, ex, _, _ := autoService(t, 20)
	a := device(t, st, "ok-a", "198.18.0.1", "mayak-ro")
	b := device(t, st, "ok-b", "198.18.0.2", "mayak-ro")
	optIn(t, st, a)
	failsOn(s, a, "203.0.113.9", 3)
	waitUntil(t, "blocked", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		o := s.active["203.0.113.9"]
		return o != nil && o.State == "blocked"
	})
	optIn(t, st, b)
	s.Joined([]int64{b})
	waitUntil(t, "on the new one, too", func() bool { return reflect.DeepEqual(results(s, "203.0.113.9"), []string{"block:", "block:"}) })
	s.Joined([]int64{a, b}) // both have it
	time.Sleep(100 * time.Millisecond)
	if n := ex.count("203.0.113.9"); n != 2 {
		t.Errorf("%d writes", n)
	}
}

// V10: a person's word during the safety stop stands; the count of new blocks
// an hour and Mayak's last own address outlive a restart.
func TestV10TheSafetyStop(t *testing.T) {
	ctx := context.Background()
	s, st, _ := testService(t)
	var mode atomic.Value
	mode.Store("auto")
	s.Config = func() Config {
		return Config{Mode: mode.Load().(string), Threshold: 3, Window: 10 * time.Minute, Timeout: time.Hour, ResumeAfter: time.Hour}
	}
	s.Pause = func() error { mode.Store("audit"); s.ModeSet(ctx); return nil } // the person's word lands right here
	s.pause(ctx, "x", 1, "later", time.Now().Add(time.Hour), time.Now(), 0)
	if at := s.ResumeAt(); !at.IsZero() {
		t.Errorf("auto comes back at %v", at)
	}

	a, b, _, _, stop := autoService(t, 20)
	gw := device(t, b, "ok-gw", "198.18.0.1", "mayak-ro")
	optIn(t, b, gw)
	for _, ip := range []string{"203.0.113.9", "203.0.113.10"} {
		failsOn(a, gw, ip, 3)
		waitUntil(t, "blocked", func() bool { return reflect.DeepEqual(results(a, ip), []string{"block:"}) })
	}
	stop()
	if n := len((&Service{Store: b}).recentBlocks(ctx)); n != 2 {
		t.Errorf("%d blocks of the last hour known after a restart, want 2", n)
	}

	long := time.Now().Add(-90 * 24 * time.Hour).UnixMilli()
	_ = st.SaveLearned(ctx, "192.0.2.1", long-1)
	_ = st.SaveLearned(ctx, "192.0.2.2", long)
	if err := st.PruneLearned(ctx, time.Now().Add(-learnedFor).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Learned(ctx, time.Now().Add(-learnedFor).UnixMilli()); len(got) != 1 || got["192.0.2.2"] != long {
		t.Errorf("own addresses kept: %v, want the last one", got)
	}
}
