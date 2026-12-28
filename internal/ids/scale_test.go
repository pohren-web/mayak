package ids

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// Attack review A14: the safety stop follows the size of the fleet - 2 new
// blocks an hour for every router, never under the 20 a small site had,
// never over 240 (ADR-0008 "Scale").
func TestAutoLimitFollowsTheFleet(t *testing.T) {
	for routers, want := range map[int]int{0: 20, 1: 20, 10: 20, 11: 22, 30: 60, 120: 240, 1000: 240} {
		if got := autoLimit(routers); got != want {
			t.Errorf("%d routers: %d new blocks an hour, want %d", routers, got, want)
		}
	}
	s, st, _ := testService(t)
	for i, name := range []string{"a", "b", "c"} {
		device(t, st, "gw-"+name, "198.18.0."+string(rune('1'+i)), "mayak-ro")
	}
	s.Config = func() Config { return Config{Mode: "audit", Threshold: 3, Window: time.Minute, Timeout: time.Hour} }
	if n, auto := s.Limit(); n != 20 || !auto {
		t.Fatalf("no number set: limit %d, auto %v; want 20 from the fleet", n, auto)
	}
	s.Config = func() Config {
		return Config{Mode: "audit", Threshold: 3, Window: time.Minute, Timeout: time.Hour, MaxPerHour: 7}
	}
	if n, auto := s.Limit(); n != 7 || auto {
		t.Fatalf("a number set by hand: limit %d, auto %v; want 7", n, auto)
	}
}

// Attack review A14: an IPv6 source is counted under its /64 - however many
// addresses of the network it tries from, it is one offender, and the entry
// on the routers is the network. A /64 that holds an address never counted
// is not blocked as a whole: its addresses are counted one by one.
func TestIPv6IsCountedByNetwork(t *testing.T) {
	ctx := context.Background()
	s, st, _ := testService(t)
	gw := device(t, st, "gw", "198.18.0.1", "mayak-ro")
	if _, err := st.AddWhitelist(ctx, "2001:db8:c:d::5/128", "an admin at home"); err != nil {
		t.Fatal(err)
	}
	s.Reload(ctx) // as the API does after a change of the whitelist
	var detected []string
	s.OnDetect = func(ip string, _, _ int, _ []string) { detected = append(detected, ip) }
	s.Config = func() Config {
		return Config{Mode: "audit", Threshold: 3, Window: 10 * time.Minute, Timeout: time.Hour}
	}
	for _, ip := range []string{"2001:db8:a:b::1", "2001:db8:a:b:ffff::2", "2001:db8:a:b:1:2:3:4"} { // one failure each
		s.Observe(ctx, gw, time.Now(), "login failure for user admin from "+ip+" via ssh")
	}
	for _, ip := range []string{"2001:db8:c:d::1", "2001:db8:c:d::2", "2001:db8:c:d::3"} { // next to the whitelisted address
		s.Observe(ctx, gw, time.Now(), "login failure for user admin from "+ip+" via ssh")
	}
	s.Observe(ctx, gw, time.Now(), "login failure for user admin from 2001:db8:a:c::1 via ssh") // another network
	list, _ := st.Offenders(ctx, 0)
	if len(list) != 1 || list[0].IP != "2001:db8:a:b::" || list[0].Failures != 3 || !list[0].Confirmed {
		t.Fatalf("offenders %+v, want the one network 2001:db8:a:b::", list)
	}
	if len(detected) != 1 || detected[0] != "2001:db8:a:b::/64" {
		t.Fatalf("told of %v, want the network with its length", detected)
	}

	net, host := netip.MustParseAddr("2001:db8:a:b::"), netip.MustParseAddr("2001:db8:a:b::1")
	if !IsNet(net) || IsNet(host) || IsNet(netip.MustParseAddr("203.0.113.0")) || Label(net) != "2001:db8:a:b::/64" || Label(host) != "2001:db8:a:b::1" {
		t.Fatal("IsNet / Label")
	}
	if got := BlockScript(net, time.Hour); !strings.Contains(got, "/ipv6 firewall address-list find where list=\"mayak-blocklist\" and address=\"2001:db8:a:b::/64\"") ||
		!strings.Contains(got, "address=2001:db8:a:b::/64 timeout=1h") {
		t.Fatalf("block script of a network:\n%s", got)
	}
	if got := ReleaseScript(net); got != "/ipv6 firewall address-list remove [find where list=\"mayak-blocklist\" and address=\"2001:db8:a:b::/64\"]" {
		t.Fatalf("release script of a network: %s", got)
	}

	// a whitelist entry inside a listed network takes the network off the list
	if _, err := st.AddWhitelist(ctx, "2001:db8:a:b::77/128", "found out: ours"); err != nil {
		t.Fatal(err)
	}
	s.Reload(ctx)
	if list, _ := st.Offenders(ctx, 0); len(list) != 0 {
		t.Fatalf("still listed with a whitelisted address in it: %+v", list)
	}
}

// Attack review A14: the safety stop is not for good. Auto mode comes back
// by itself after ResumeAfter, says so, starts its count of new blocks anew
// and blocks what was confirmed while it was off; a mode set by hand
// meanwhile cancels the return.
func TestAutoComesBackAfterTheSafetyStop(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	mode, after := "auto", time.Hour // the test brings the return forward itself: no race with a slow computer (queue 79)
	var resumed, paused []string
	s, st, ex, _, _ := autoService(t, 2, func(s *Service) {
		s.Every = 50 * time.Millisecond
		s.Config = func() Config {
			mu.Lock()
			defer mu.Unlock()
			return Config{Mode: mode, Threshold: 3, Window: 10 * time.Minute, Timeout: 72 * time.Hour, MaxPerHour: 2, ResumeAfter: after}
		}
		s.Pause = func() error { mu.Lock(); mode = "audit"; mu.Unlock(); return nil }
		s.Resume = func() error { mu.Lock(); mode = "auto"; mu.Unlock(); return nil }
		s.OnResumed = func(detail string, _, _ int) { mu.Lock(); resumed = append(resumed, detail); mu.Unlock() }
		s.OnPaused = func(reason string, _ int, _ string) { mu.Lock(); paused = append(paused, reason); mu.Unlock() }
	})
	modeNow := func() string { mu.Lock(); defer mu.Unlock(); return mode }
	told := func(list *[]string) []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), *list...) }
	gw := device(t, st, "ok-gw", "198.18.0.1", "mayak-ro")
	optIn(t, st, gw)
	burst := func(ip string) {
		for i := 0; i < 3; i++ {
			s.Observe(ctx, gw, time.Now(), "login failure for user admin from "+ip+" via ssh")
		}
	}
	runs := func() []string { ex.mu.Lock(); defer ex.mu.Unlock(); return append([]string(nil), ex.runs...) }
	ran := func(ip string) bool { return strings.Contains(strings.Join(runs(), "\n"), "address=\""+ip+"\"") }

	burst("203.0.113.21")
	burst("203.0.113.22")
	waitUntil(t, "two blocks", func() bool { return len(runs()) == 2 })
	burst("203.0.113.23") // the third within the hour: the stop
	waitUntil(t, "the stop", func() bool { return modeNow() == "audit" && len(told(&paused)) == 1 })
	if p := told(&paused); !strings.Contains(p[0], "more than 2 new blocks within an hour") || !strings.Contains(p[0], "comes back by itself") {
		t.Fatalf("paused %q", p)
	}
	burst("203.0.113.24") // confirmed while auto is off: listed only
	if ran("203.0.113.23") || ran("203.0.113.24") {
		t.Fatalf("blocked during the stop: %v", runs())
	}
	if left := time.Until(s.ResumeAt()); left < after-time.Minute || left > after {
		t.Fatalf("auto mode comes back in %s, want %s", left, after)
	}
	sooner := func(in time.Duration) {
		s.mu.Lock()
		at := s.pausedAt
		s.mu.Unlock()
		s.setResume(ctx, time.Now().Add(in), at)
	}
	sooner(0)

	waitUntil(t, "auto mode back", func() bool { return modeNow() == "auto" })
	waitUntil(t, "the held address blocked", func() bool { return ran("203.0.113.24") })
	// the held address is queued before the return is told (auto.go): the
	// block may run first, so the message is waited for too
	waitUntil(t, "the return told", func() bool { return len(told(&resumed)) > 0 })
	if r := told(&resumed); len(r) != 1 || !strings.Contains(r[0], "auto mode is on again") {
		t.Fatalf("resumed %q", r)
	}
	if !s.ResumeAt().IsZero() {
		t.Fatal("the return is still pending after it happened")
	}
	// at most half the limit of the held ones (1 of 2 here), the latest first
	if ran("203.0.113.23") {
		t.Fatalf("more than half the limit was blocked on the return: %v", runs())
	}
	// the count starts anew: one more new block fits without a stop
	burst("203.0.113.25")
	waitUntil(t, "a new block after the return", func() bool { return ran("203.0.113.25") })
	if modeNow() != "auto" {
		t.Fatal("stopped again at once: the count of new blocks was not started anew")
	}

	// the next stop, and a person sets the mode by hand: nothing comes back
	burst("203.0.113.26")
	waitUntil(t, "the second stop", func() bool { return modeNow() == "audit" && !s.ResumeAt().IsZero() })
	sooner(time.Second)
	s.ModeSet(ctx)
	time.Sleep(1200 * time.Millisecond)
	if modeNow() != "audit" || !s.ResumeAt().IsZero() {
		t.Fatalf("auto came back after a person set the mode: mode %s", modeNow())
	}
	stored, _ := st.StoredSettings(ctx)
	if v, ok := stored[resumeKey]; ok {
		t.Fatalf("the cancelled return is still stored: %q", v)
	}
}

// The safety stop switches the mode to audit before it sets when auto mode
// comes back: the other way round, a tick of the watch between the two saw
// auto mode with a return set, took it for a person's word and dropped the
// return for good (failed now and then under load; the real switch writes
// the settings). Here the switch is slow and the ticks quick.
func TestReturnSurvivesASlowSwitchToAudit(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	mode, stops, returns := "auto", 0, 0
	s, st, ex, _, _ := autoService(t, 2, func(s *Service) {
		s.Every = 2 * time.Millisecond
		s.Config = func() Config {
			mu.Lock()
			defer mu.Unlock()
			return Config{Mode: mode, Threshold: 3, Window: 10 * time.Minute, Timeout: 72 * time.Hour, MaxPerHour: 2, ResumeAfter: 300 * time.Millisecond}
		}
		s.Pause = func() error {
			time.Sleep(100 * time.Millisecond)
			mu.Lock()
			mode = "audit"
			stops++
			mu.Unlock()
			return nil
		}
		s.Resume = func() error { mu.Lock(); mode = "auto"; returns++; mu.Unlock(); return nil }
	})
	count := func(n *int) int { mu.Lock(); defer mu.Unlock(); return *n }
	gw := device(t, st, "ok-gw", "198.18.0.1", "mayak-ro")
	optIn(t, st, gw)
	burst := func(ip string) {
		for i := 0; i < 3; i++ {
			s.Observe(ctx, gw, time.Now(), "login failure for user admin from "+ip+" via ssh")
		}
	}
	runs := func() int { ex.mu.Lock(); defer ex.mu.Unlock(); return len(ex.runs) }
	burst("203.0.113.31")
	burst("203.0.113.32")
	waitUntil(t, "two blocks", func() bool { return runs() == 2 })
	burst("203.0.113.33") // the third within the hour: the stop
	waitUntil(t, "the stop", func() bool { return count(&stops) == 1 })
	// a return dropped while the mode switched never comes; the time it is set
	// for is not looked at in between, it is set after the switch (queue 79)
	waitUntil(t, "auto mode back: the return was not dropped while the mode switched", func() bool { return count(&returns) == 1 })
}
