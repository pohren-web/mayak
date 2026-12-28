package ids

import (
	"context"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// The scripts as they ran on a CHR 7.24.4: add with a timeout or renew it
// (no duplicate), IPv6 with its /128, removal (an absent entry is no error).
func TestScripts(t *testing.T) {
	v4 := netip.MustParseAddr("203.0.113.9")
	if got, want := BlockScript(v4, 72*time.Hour), `:local id [/ip firewall address-list find where list="mayak-blocklist" and address="203.0.113.9"]`+"\n"+
		`:if ([:len $id] = 0) do={/ip firewall address-list add list=mayak-blocklist address=203.0.113.9 timeout=72h comment="Mayak: login attacks"} else={/ip firewall address-list set $id timeout=72h}`; got != want {
		t.Errorf("v4:\n%s\nwant\n%s", got, want)
	}
	v6 := netip.MustParseAddr("2001:db8::66")
	if got := BlockScript(v6, 30*time.Minute); !strings.Contains(got, `/ipv6 firewall address-list find where list="mayak-blocklist" and address="2001:db8::66/128"`) ||
		!strings.Contains(got, "address=2001:db8::66/128 timeout=1h") {
		t.Errorf("v6: %s", got)
	}
	if got := ReleaseScript(v6); got != `/ipv6 firewall address-list remove [find where list="mayak-blocklist" and address="2001:db8::66/128"]` {
		t.Errorf("release: %s", got)
	}
}

// fakeExec answers by device name: "bad" refuses the command, "gone" is not
// reached, "lost" breaks off while it runs - until fine is set.
type fakeExec struct {
	mu   sync.Mutex
	runs []string
	fine bool
}

// Run sends script to every router that opted in.
func (b *Blocker) Run(ctx context.Context, script string) ([]Result, error) {
	list, err := b.Store.IDSBlockDevices(ctx)
	if err != nil {
		return nil, err
	}
	return b.RunOn(ctx, script, list), nil
}

func (f *fakeExec) Exec(_ context.Context, t fleet.Target, _ poller.Cred, script string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs = append(f.runs, t.Name+": "+strings.SplitN(script, "\n", 2)[0])
	switch {
	case f.fine:
		return "", nil
	case strings.HasPrefix(t.Name, "lost"):
		return "", poller.ErrLost
	case strings.HasPrefix(t.Name, "bad"):
		return "", &poller.CommandError{Line: "not enough permissions (9) (/ip/firewall/address-list/add; line 2)"}
	case strings.HasPrefix(t.Name, "gone"):
		return "", &poller.NotSentError{Reason: "timeout"}
	}
	return "", nil
}

func optIn(t *testing.T, st *fleet.Store, ids ...int64) {
	t.Helper()
	if err := st.SetIDSBlock(context.Background(), ids, true); err != nil {
		t.Fatal(err)
	}
}

func TestBlockerStopsAfterFailures(t *testing.T) {
	_, st, _ := testService(t)
	a := device(t, st, "ok-a", "198.18.0.1", "mayak-ro")
	b := device(t, st, "bad-b", "198.18.0.2", "mayak-ro")
	c := device(t, st, "gone-c", "198.18.0.3", "mayak-ro")
	d := device(t, st, "bad-d", "198.18.0.4", "mayak-ro")
	e := device(t, st, "ok-e", "198.18.0.6", "mayak-ro")
	device(t, st, "not-opted", "198.18.0.5", "mayak-ro")
	optIn(t, st, a, b, c, d, e)
	ex := &fakeExec{}
	res, err := (&Blocker{Store: st, Exec: ex}).Run(context.Background(), BlockScript(netip.MustParseAddr("203.0.113.9"), time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range res {
		got = append(got, r.Name+"="+r.Error)
	}
	// "gone" is no failure of the run since audit D1: nothing reached it
	const refused = "refused: not enough permissions (9) (/ip/firewall/address-list/add; line 2)"
	want := []string{"ok-a=", "bad-b=" + refused, "gone-c=deferred: timeout (tried again by itself)", "bad-d=" + refused,
		"ok-e=held: the run stopped after 2 failed routers"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	if len(ex.runs) != 4 {
		t.Fatalf("ran on %v", ex.runs)
	}
}

// Audit D1: two switched-off routers first in the order kept every other
// router from blocking, for good. Now the others get the block at once, an
// offline one is not even tried, and what waits is written by itself in one
// script when the router answers again.
func TestUnreachableRoutersDoNotStopABlock(t *testing.T) {
	ctx := context.Background()
	s, st, ex, _, _ := autoService(t, 20, func(s *Service) { s.RetryEvery, s.Blocker.Rest = 30*time.Millisecond, 50*time.Millisecond })
	off := device(t, st, "ok-off", "198.18.0.1", "mayak-ro")
	gone := device(t, st, "gone-b", "198.18.0.2", "mayak-ro")
	gone2 := device(t, st, "gone-c", "198.18.0.3", "mayak-ro")
	ok := device(t, st, "ok-d", "198.18.0.4", "mayak-ro")
	optIn(t, st, off, gone, gone2, ok)
	status := func(v string) {
		if _, err := st.DB.Exec("UPDATE devices SET status=? WHERE id=?", v, off); err != nil {
			t.Fatal(err)
		}
	}
	status("offline")
	row := func(ip string, id int64) string {
		rows, _ := st.BlockRows(ctx)
		for _, r := range rows[ip] {
			if r.DeviceID == id && r.Action == "block" {
				return r.Error
			}
		}
		return "no result"
	}
	for _, ip := range []string{"203.0.113.9", "203.0.113.10"} {
		for i := 0; i < 3; i++ {
			s.Observe(ctx, ok, time.Now(), "login failure for user admin from "+ip+" via ssh")
		}
		waitUntil(t, ip+" on the router that works", func() bool { return row(ip, ok) == "" })
		if got := row(ip, off); got != deferredOffline {
			t.Fatalf("offline: %q", got)
		}
	}
	onOff := func() (n int, last string) {
		ex.mu.Lock()
		defer ex.mu.Unlock()
		for _, r := range ex.runs {
			if strings.HasPrefix(r, "ok-off") {
				n, last = n+1, r
			}
		}
		return
	}
	if n, _ := onOff(); n != 0 {
		t.Fatal("an offline router was tried")
	}
	status("online")
	ex.mu.Lock()
	ex.fine = true
	ex.mu.Unlock()
	waitUntil(t, "everything that waited written", func() bool {
		for _, ip := range []string{"203.0.113.9", "203.0.113.10"} {
			for _, id := range []int64{off, gone, gone2, ok} {
				if row(ip, id) != "" {
					return false
				}
			}
		}
		return true
	})
	if n, last := onOff(); n != 1 || !strings.Contains(last, ":local id1 ") {
		t.Fatalf("two addresses waited: %d scripts, the last %q", n, last)
	}
}

// The other half of audit D1: a stop is for the run, not for good - but when
// the connection broke while an address was written, that address (it may be
// Mayak's own) goes nowhere else until such a router answers a login again.
func TestHeldRoutersGoOnUnlessTheConnectionWasLost(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"bad", "lost"} {
		s, st, ex, _, _ := autoService(t, 20, func(s *Service) { s.RetryEvery, s.Blocker.Rest = 30*time.Millisecond, time.Hour })
		a := device(t, st, kind+"-a", "198.18.0.1", "mayak-ro")
		b := device(t, st, kind+"-b", "198.18.0.2", "mayak-ro")
		c := device(t, st, "ok-c", "198.18.0.3", "mayak-ro")
		optIn(t, st, a, b, c)
		for i := 0; i < 3; i++ {
			s.Observe(ctx, c, time.Now(), "login failure for user admin from 203.0.113.9 via ssh")
		}
		last := func() string {
			rows, _ := st.BlockRows(ctx)
			if r := rows["203.0.113.9"]; len(r) == 3 {
				return r[2].Error
			}
			return "no result"
		}
		if kind == "bad" {
			waitUntil(t, "the held router written after two refusals", func() bool { return last() == "" })
			continue
		}
		waitUntil(t, "the stop", func() bool { return strings.HasPrefix(last(), "held:") })
		time.Sleep(200 * time.Millisecond)
		ex.mu.Lock()
		n := len(ex.runs)
		ex.mu.Unlock()
		if n != 2 || !strings.HasPrefix(last(), "held:") {
			t.Fatalf("after two lost connections the address went on: %d runs, %q", n, last())
		}
	}
	for _, c := range []struct {
		now, was string
		want     bool
	}{
		{deferredOffline, "lost: x", false}, {"deferred: timeout (tried again by itself)", "lost: x", false}, {"held: x", "lost: x", false},
		{"refused: x", "lost: x", true}, {"", "lost: x", true}, {deferredResting + "x", "refused: x", false}, {deferredOffline, deferredInRun, true},
	} {
		if got := tells(c.now, c.was); got != c.want {
			t.Errorf("tells(%q, %q) = %v", c.now, c.was, got)
		}
	}
}

func autoService(t *testing.T, maxPerHour int, setup ...func(*Service)) (*Service, *fleet.Store, *fakeExec, *string, context.CancelFunc) {
	t.Helper()
	s, st, _ := testService(t)
	mode := "auto"
	var mu sync.Mutex
	s.Config = func() Config {
		mu.Lock()
		defer mu.Unlock()
		return Config{Mode: mode, Threshold: 3, Window: 10 * time.Minute, Timeout: 72 * time.Hour, MaxPerHour: maxPerHour}
	}
	s.Pause = func() error { mu.Lock(); mode = "audit"; mu.Unlock(); return nil }
	// auto mode runs only with a whitelist and Mayak's own address known (REVIEW R5)
	if _, err := st.AddWhitelist(context.Background(), "198.51.100.0/24", "the admins"); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveLearned(context.Background(), "192.0.2.200", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	ex := &fakeExec{}
	s.Blocker = &Blocker{Store: st, Exec: ex}
	for _, f := range setup { // before the worker starts
		f(s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go s.Run(ctx)
	t.Cleanup(cancel)
	return s, st, ex, &mode, cancel
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	// half a minute: under the race detector on a busy runner 4 s were too few
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

func TestAutoBlocksReleasesAndStopsItself(t *testing.T) {
	ctx := context.Background()
	s, st, ex, _, _ := autoService(t, 2)
	// OnPaused runs on the worker: what it records is read under pmu (REVIEW R18)
	var pmu sync.Mutex
	var paused []string
	s.OnPaused = func(reason string, _ int, _ string) { pmu.Lock(); paused = append(paused, reason); pmu.Unlock() }
	pausedNow := func() []string { pmu.Lock(); defer pmu.Unlock(); return append([]string(nil), paused...) }
	gw := device(t, st, "ok-gw", "198.18.0.1", "mayak-ro")
	optIn(t, st, gw)
	burst := func(ip string) {
		for i := 0; i < 3; i++ {
			s.Observe(ctx, gw, time.Now(), "login failure for user admin from "+ip+" via ssh")
		}
	}
	runs := func() int { ex.mu.Lock(); defer ex.mu.Unlock(); return len(ex.runs) }

	burst("203.0.113.9")
	waitUntil(t, "the first block", func() bool { return runs() == 1 })
	waitUntil(t, "blocked state", func() bool {
		s.flush(ctx)
		list, _ := st.Offenders(ctx, 0)
		return len(list) == 1 && list[0].State == "blocked"
	})
	rows, _ := st.BlockRows(ctx)
	if r := rows["203.0.113.9"]; len(r) != 1 || r[0].DeviceID != gw || r[0].Action != "block" || r[0].Error != "" {
		t.Fatalf("results %+v", rows)
	}

	// by hand: released on the router and here; it may be caught again later
	res, err := s.Release(ctx, netip.MustParseAddr("203.0.113.9"))
	if err != nil || len(res) != 1 || res[0].Error != "" {
		t.Fatalf("%+v %v", res, err)
	}
	ex.mu.Lock()
	last := ex.runs[len(ex.runs)-1]
	ex.mu.Unlock()
	if !strings.Contains(last, "remove [find where list=\"mayak-blocklist\" and address=\"203.0.113.9\"]") {
		t.Fatalf("release ran %q", last)
	}
	if list, _ := st.Offenders(ctx, time.Now().Add(time.Second).UnixMilli()); len(list) != 0 {
		t.Fatalf("still active: %+v", list)
	}

	// the safety stop: two new blocks an hour, the third switches to audit
	burst("203.0.113.10")
	waitUntil(t, "the second block", func() bool { return runs() == 3 })
	burst("203.0.113.11")
	waitUntil(t, "the pause", func() bool { return len(pausedNow()) == 1 })
	if mode, p := s.Config().Mode, pausedNow(); mode != "audit" || runs() != 3 || !strings.Contains(p[0], "more than 2 new blocks within an hour") {
		t.Fatalf("mode %s, runs %d, paused %v", mode, runs(), p)
	}
	burst("203.0.113.12") // audit now: listed, not blocked
	time.Sleep(100 * time.Millisecond)
	if runs() != 3 {
		t.Fatalf("blocked in audit mode: %v", ex.runs)
	}
}

// REVIEW R5: without a whitelist, or with Mayak's own address unknown,
// auto mode writes nothing — the watch goes back to audit and says why.
func TestAutoNeedsAWhitelistAndOwnAddress(t *testing.T) {
	ctx := context.Background()
	s, st, _ := testService(t)
	var mu sync.Mutex
	mode := "auto"
	s.Config = func() Config {
		mu.Lock()
		defer mu.Unlock()
		return Config{Mode: mode, Threshold: 3, Window: 10 * time.Minute, Timeout: 72 * time.Hour, MaxPerHour: 20}
	}
	s.Pause = func() error { mu.Lock(); mode = "audit"; mu.Unlock(); return nil }
	var pmu sync.Mutex
	var paused []string
	s.OnPaused = func(reason string, _ int, _ string) { pmu.Lock(); paused = append(paused, reason); pmu.Unlock() }
	ex := &fakeExec{}
	s.Blocker = &Blocker{Store: st, Exec: ex}
	if why := s.AutoReady(ctx); !strings.Contains(why, "whitelist") {
		t.Fatalf("ready without a whitelist: %q", why)
	}
	if _, err := st.AddWhitelist(ctx, "198.51.100.0/24", "the admins"); err != nil {
		t.Fatal(err)
	}
	if why := s.AutoReady(ctx); !strings.Contains(why, "own address") {
		t.Fatalf("ready without Mayak's own address: %q", why)
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go s.Run(cctx)
	gw := device(t, st, "ok-gw", "198.18.0.1", "mayak-ro")
	optIn(t, st, gw)
	for i := 0; i < 3; i++ {
		s.Observe(ctx, gw, time.Now(), "login failure for user admin from 203.0.113.9 via ssh")
	}
	// told after the mode is switched: waited for, not read at once (queue 79)
	waitUntil(t, "back to audit, and told", func() bool { pmu.Lock(); defer pmu.Unlock(); return len(paused) > 0 })
	if s.Config().Mode != "audit" {
		t.Fatal("told, but still in auto mode")
	}
	ex.mu.Lock()
	n := len(ex.runs)
	ex.mu.Unlock()
	if n != 0 {
		t.Fatalf("wrote to a router %d times", n)
	}
	pmu.Lock()
	defer pmu.Unlock()
	if len(paused) != 1 || !strings.Contains(paused[0], "own address") {
		t.Fatalf("paused %q", paused)
	}
}

// REVIEW R10: a router in a run (an upgrade, bulk commands) takes no other
// write (ADR-0005 §10): the block waits for it — not a failure, so it never
// trips the safety stop for the routers after it — and is written once the
// run is over.
func TestBlockerDefersRoutersInARun(t *testing.T) {
	_, st, _ := testService(t)
	a := device(t, st, "ok-a", "198.18.0.1", "mayak-ro")
	b := device(t, st, "bad-b", "198.18.0.2", "mayak-ro")
	c := device(t, st, "ok-c", "198.18.0.3", "mayak-ro")
	optIn(t, st, a, b, c)
	ex := &fakeExec{}
	bl := &Blocker{Store: st, Exec: ex, StopAfter: 2, Claim: func(id int64) (func(), bool) { return func() {}, id != a }}
	res, err := bl.Run(context.Background(), BlockScript(netip.MustParseAddr("203.0.113.9"), time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range res {
		got = append(got, r.Name+"="+r.Error)
	}
	want := []string{"ok-a=" + deferredInRun, "bad-b=refused: not enough permissions (9) (/ip/firewall/address-list/add; line 2)", "ok-c="}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	if len(ex.runs) != 2 || strings.HasPrefix(ex.runs[0], "ok-a") {
		t.Fatalf("ran on %v", ex.runs)
	}
}

func TestDeferredBlockIsWrittenAfterTheRun(t *testing.T) {
	ctx := context.Background()
	var busy atomic.Bool
	busy.Store(true)
	s, st, ex, _, _ := autoService(t, 20, func(s *Service) {
		s.Blocker.Claim = func(int64) (func(), bool) { return func() {}, !busy.Load() }
		s.RetryEvery = 50 * time.Millisecond
	})
	gw := device(t, st, "ok-gw", "198.18.0.1", "mayak-ro")
	optIn(t, st, gw)
	for i := 0; i < 3; i++ {
		s.Observe(ctx, gw, time.Now(), "login failure for user admin from 203.0.113.9 via ssh")
	}
	row := func() fleet.BlockRow {
		rows, _ := st.BlockRows(ctx)
		if r := rows["203.0.113.9"]; len(r) == 1 {
			return r[0]
		}
		return fleet.BlockRow{}
	}
	waitUntil(t, "the block deferred", func() bool { return row().Error == deferredInRun })
	time.Sleep(200 * time.Millisecond) // retried meanwhile: still in the run, nothing written
	ex.mu.Lock()
	n := len(ex.runs)
	ex.mu.Unlock()
	if n != 0 {
		t.Fatalf("wrote to a router in a run: %d", n)
	}
	busy.Store(false)
	waitUntil(t, "the block written after the run", func() bool { r := row(); return r.Action == "block" && r.Error == "" })
	ex.mu.Lock()
	defer ex.mu.Unlock()
	if len(ex.runs) != 1 {
		t.Fatalf("runs %v", ex.runs)
	}
}

// ADR-0008 "Trust" (attack review A3, A4): a message whose sender can be
// forged lists an address and nothing more. Threshold 3 here.
func TestUntrustedMessagesNeverSteerABlock(t *testing.T) {
	ctx := context.Background()
	s, st, ex, _, _ := autoService(t, 20)
	gw := device(t, st, "ok-gw", "198.18.0.1", "mayak-ro")
	optIn(t, st, gw)
	runs := func() int { ex.mu.Lock(); defer ex.mu.Unlock(); return len(ex.runs) }
	listed := func(ip string) *fleet.Offender {
		s.flush(ctx)
		list, _ := st.Offenders(ctx, 0)
		for i := range list {
			if list[i].IP == ip {
				return &list[i]
			}
		}
		return nil
	}
	failure := func(ip string, trusted bool) {
		s.ObserveFrom(ctx, gw, time.Now(), "login failure for user admin from "+ip+" via ssh", trusted)
	}

	// A3: two forged and one real reach the threshold of the list, not of the block
	failure("203.0.113.61", false)
	failure("203.0.113.61", false)
	failure("203.0.113.61", true)
	if o := listed("203.0.113.61"); o == nil || o.Confirmed || o.State != "detected" {
		t.Fatalf("after 2 forged + 1 real: %+v", o)
	}
	failure("203.0.113.61", true)
	time.Sleep(100 * time.Millisecond)
	if runs() != 0 {
		t.Fatalf("two trusted failures of three wrote to a router: %v", ex.runs)
	}
	failure("203.0.113.61", true)
	waitUntil(t, "the block after three trusted failures", func() bool { return runs() == 1 })
	waitUntil(t, "confirmed and blocked", func() bool {
		o := listed("203.0.113.61")
		return o != nil && o.Confirmed && o.State == "blocked"
	})

	// A4: listed from forged messages, then the real attack
	for i := 0; i < 5; i++ {
		failure("203.0.113.62", false)
	}
	before := listed("203.0.113.62")
	if before == nil || before.Confirmed || runs() != 1 {
		t.Fatalf("forged only: %+v, runs %d", before, runs())
	}
	for i := 0; i < 3; i++ {
		failure("203.0.113.62", true)
	}
	waitUntil(t, "the block of an address listed from forged messages", func() bool { return runs() == 2 })
	waitUntil(t, "confirmed and blocked", func() bool {
		o := listed("203.0.113.62")
		return o != nil && o.Confirmed && o.State == "blocked" && o.Failures == 8 && o.Until >= before.Until
	})

	// a flood of forged failures does not push the real ones out of the count
	failure("203.0.113.63", true)
	failure("203.0.113.63", true)
	for i := 0; i < 200; i++ {
		failure("203.0.113.63", false)
	}
	failure("203.0.113.63", true)
	waitUntil(t, "the block in spite of the flood", func() bool { return runs() == 3 })

	// blocked already: more trusted failures (from routers that do not block) queue nothing
	for i := 0; i < 9; i++ {
		failure("203.0.113.61", true)
	}
	time.Sleep(100 * time.Millisecond)
	if runs() != 3 {
		t.Fatalf("a blocked address was blocked again: %v", ex.runs)
	}
}

// Attack review A5: only a trusted "logged in" line teaches Mayak's own
// address, and each new one is in the activity log.
func TestOwnAddressLearnedFromTrustedMessagesOnly(t *testing.T) {
	ctx := context.Background()
	s, st, _ := testService(t)
	gw := device(t, st, "own-gw", "198.18.0.9", "mayak-ro")
	s.Reload(ctx)
	s.OwnLogin = func(context.Context, int64, string, time.Time) bool { return true } // Mayak logs in all the time
	now := time.Now()
	s.ObserveFrom(ctx, gw, now, "user mayak-ro logged in from 203.0.113.70 via ssh", false)
	settle(ctx, s)
	if got := s.Learned(); len(got) != 0 {
		t.Fatalf("a forged login taught %v", got)
	}
	s.ObserveFrom(ctx, gw, now, "user mayak-ro logged in from 203.0.113.71 via ssh", true)
	settle(ctx, s)
	s.ObserveFrom(ctx, gw, now.Add(time.Second), "user mayak-ro logged in from 203.0.113.71 via ssh", true)
	settle(ctx, s)
	if got := s.Learned(); !reflect.DeepEqual(got, []string{"203.0.113.71"}) {
		t.Fatalf("learned %v", got)
	}
	log, err := st.ListActivity(ctx, nil, 50)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range log {
		if a.Action == "ids-own-address" {
			n++
			if a.Target == nil || *a.Target != "203.0.113.71" || a.Detail == nil || !strings.Contains(*a.Detail, "own-gw logged the login of mayak-ro via ssh") {
				t.Fatalf("activity entry %+v", a)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d activity entries for one new address", n)
	}
}

// Attack review A6, ADR-0011. RouterOS cuts a message at a line break inside
// a user name and sends each piece as a message of its own: a piece reads as
// the failed login of any address. Only a CEF event whose own fields say
// what its text says is trusted. The pieces are listed at most, the activity
// log tells once an hour - and the router's real reports go on counting:
// nobody switches them off with such a name (0.6.3 distrusted the router for
// the window).
func TestOnlyAProvenMessageBlocks(t *testing.T) {
	for msg, want := range map[string]bool{
		"login failure for user x":                              true,
		"login failure for user x from 203.0.113.9":             true,
		"login failure for user admin from 203.0.113.9 via ssh": false,
		"login failure for user admin via local":                false, // no address, still whole
		"y from 192.0.2.77 via ssh":                             false, // not a failure line at all
		"login failure for user " + strings.Repeat("a", 2000):   false, // cut by a length limit, maybe
		"user admin logged in from 203.0.113.9 via ssh":         false,
	} {
		if got := Cut(msg); got != want {
			t.Errorf("Cut(%q) = %v, want %v", msg, got, want)
		}
	}
	const failed, loggedIn = "login failure for user admin from 203.0.113.9 via ssh", "user mayak-ro logged in from 203.0.113.9 via ssh"
	for _, c := range []struct {
		msg  string
		p    Proof
		want bool
	}{
		{failed, Proof{CEF: true, Outcome: "failure", Src: "203.0.113.9"}, true},
		{loggedIn, Proof{CEF: true, Outcome: "success", Src: "203.0.113.9"}, true},
		{"login failure for user admin from 2001:db8::9 via ssh", Proof{CEF: true, Outcome: "failure", Src: "2001:DB8:0::9"}, true},
		{failed, Proof{CEF: true}, false}, // a piece of a cut record: no fields
		// the last line of the name comes with the first line of the fields: another address, or none
		{failed, Proof{CEF: true, Outcome: "failure", Src: "192.0.2.77"}, false},
		{failed, Proof{CEF: true, Outcome: "failure"}, false},
		{failed, Proof{CEF: true, Outcome: "success", Src: "203.0.113.9"}, false},
		{loggedIn, Proof{CEF: true, Outcome: "failure", Src: "203.0.113.9"}, false},
		// the formats "default" and "syslog" carry no fields at all
		{failed, Proof{Outcome: "failure", Src: "203.0.113.9"}, false},
		// what RouterOS adds to "denied" was not seen: never proven
		{"denied winbox/dude connect from 203.0.113.9", Proof{CEF: true, Outcome: "failure", Src: "203.0.113.9"}, false},
	} {
		e, ok := Match(c.msg)
		if !ok || c.p.Proves(e) != c.want {
			t.Errorf("%q with %+v: matched %v, proven %v, want %v", c.msg, c.p, ok, c.p.Proves(e), c.want)
		}
	}

	ctx := context.Background()
	s, st, ex, _, _ := autoService(t, 20)
	gw := device(t, st, "cut-gw", "198.18.0.1", "mayak-ro")
	other := device(t, st, "whole-gw", "198.18.0.2", "mayak-ro")
	optIn(t, st, gw)
	runs := func() int { ex.mu.Lock(); defer ex.mu.Unlock(); return len(ex.runs) }
	t0 := time.Now()
	at := func(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }
	says := func(dev int64, sec int, ip string, p Proof, sure bool) {
		s.ObserveSyslog(ctx, dev, at(sec), "login failure for user admin from "+ip+" via ssh", p, sure)
	}
	real := func(dev int64, sec int, ip string) {
		says(dev, sec, ip, Proof{CEF: true, Outcome: "failure", Src: ip}, true)
	}
	told := func() (n int) {
		log, err := st.ListActivity(ctx, nil, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range log {
			if a.Action == "ids-injection" {
				n++
				if a.Target == nil || *a.Target != "cut-gw" || a.Detail == nil || !strings.Contains(*a.Detail, "never block") {
					t.Fatalf("activity entry %+v", a)
				}
			}
		}
		return n
	}

	// two real failures; then what three logins with a line break in the
	// name make of themselves, as a CHR sent them: six pieces naming .63
	real(gw, 0, "203.0.113.66")
	real(gw, 1, "203.0.113.66")
	for i := 0; i < 3; i++ {
		s.ObserveSyslog(ctx, gw, at(2), "login failure for user x", Proof{CEF: true}, true)
		says(gw, 2, "203.0.113.63", Proof{CEF: true}, true)
		s.ObserveSyslog(ctx, gw, at(2), "y from 192.0.2.77 via ssh", Proof{CEF: true}, true)
		says(gw, 2, "203.0.113.63", Proof{CEF: true}, true)
		s.ObserveSyslog(ctx, gw, at(2), "y outcome=failure src=192.0.2.77", Proof{CEF: true}, true)
	}
	// … the same text with fields of another address, in a format without
	// fields, and with the right fields from a sender that is not sure
	says(gw, 3, "203.0.113.63", Proof{CEF: true, Outcome: "failure", Src: "192.0.2.77"}, true)
	says(gw, 3, "203.0.113.63", Proof{}, true)
	says(gw, 3, "203.0.113.63", Proof{CEF: true, Outcome: "failure", Src: "203.0.113.63"}, false)
	// a cut line from a sender that is not sure is no sign: anybody can send one
	s.ObserveSyslog(ctx, other, at(3), "login failure for user x", Proof{}, false)
	time.Sleep(100 * time.Millisecond)
	if runs() != 0 {
		t.Fatalf("pieces of a message blocked: %v", ex.runs)
	}
	s.flush(ctx)
	list, _ := st.Offenders(ctx, 0)
	if len(list) != 1 || list[0].IP != "203.0.113.63" || list[0].Confirmed || list[0].State != "detected" {
		t.Fatalf("listed, not confirmed, expected: %+v", list)
	}
	if n := told(); n != 1 {
		t.Fatalf("%d activity entries for the pieces within an hour", n)
	}

	// the router's real reports were not switched off: its third real
	// failure of .66 blocks, with the pieces all around it
	real(gw, 4, "203.0.113.66")
	waitUntil(t, "the block of the real offender", func() bool { return runs() == 1 })
	s.flush(ctx)
	list, _ = st.Offenders(ctx, 0)
	for _, o := range list {
		if blocked := o.State == "blocked" || o.Confirmed; blocked != (o.IP == "203.0.113.66") {
			t.Fatalf("%s: %+v", o.IP, o)
		}
	}

	// more pieces after an hour: the log tells again
	s.ObserveSyslog(ctx, gw, at(3700), "login failure for user x", Proof{CEF: true}, true)
	if n := told(); n != 2 {
		t.Fatalf("%d activity entries, an hour apart", n)
	}
}

// changingExec disables a router while the one before it is written to.
type changingExec struct {
	fakeExec
	then func()
}

func (c *changingExec) Exec(ctx context.Context, t fleet.Target, as poller.Cred, script string) (string, error) {
	out, err := c.fakeExec.Exec(ctx, t, as, script)
	c.then()
	return out, err
}

// Writes audit W4 (queue 75): a router disabled, or switched off from
// blocking, after the run began gets nothing any more; it is no failure.
func TestBlockerReadsEachRouterAnew(t *testing.T) {
	_, st, _ := testService(t)
	a := device(t, st, "ok-a", "198.18.0.1", "mayak-ro")
	b := device(t, st, "ok-b", "198.18.0.2", "mayak-ro")
	c := device(t, st, "ok-c", "198.18.0.3", "mayak-ro")
	d := device(t, st, "ok-d", "198.18.0.4", "mayak-ro")
	optIn(t, st, a, b, c, d)
	ex := &changingExec{then: func() {
		st.DB.Exec("UPDATE devices SET enabled=0 WHERE id=?", b)
		st.SetIDSBlock(context.Background(), []int64{c}, false)
	}}
	bl := &Blocker{Store: st, Exec: ex, StopAfter: 1}
	res, err := bl.Run(context.Background(), BlockScript(netip.MustParseAddr("203.0.113.9"), time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range res {
		got = append(got, r.Name+"="+r.Error)
	}
	want := []string{"ok-a=", "ok-b=skipped: the device is disabled", "ok-c=skipped: switched off from blocking meanwhile", "ok-d="}
	if !reflect.DeepEqual(got, want) || len(ex.runs) != 2 {
		t.Fatalf("%q, ran on %v", got, ex.runs)
	}
}
