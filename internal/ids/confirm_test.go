package ids

// Queue 80, finding I2 of the independent audit: a trusted message proves the
// router's address, not the router. What it tells is asked of the router's
// own log before a block, and before an address becomes Mayak's own.

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// honest: every router has in its log what the trusted messages told of it.
func honest(s *Service) func(context.Context, int64) ([]routeros.LoginRecord, error) {
	return func(_ context.Context, device int64) ([]routeros.LoginRecord, error) {
		s.sure.mu.Lock()
		defer s.sure.mu.Unlock()
		out := []routeros.LoginRecord{}
		for ip, list := range s.sure.hits {
			for _, h := range list {
				if h.device == device {
					out = append(out, routeros.LoginRecord{Age: time.Since(h.at), Src: ip, Via: h.via})
				}
			}
		}
		return out, nil
	}
}

// settle does what Run does with the logins waiting to be learned from; the
// routers have them in their logs.
func settle(ctx context.Context, s *Service) {
	was := s.Logins
	defer func() { s.Logins = was }()
	for {
		select {
		case o := <-s.ownQueue():
			s.Logins = func(context.Context, int64) ([]routeros.LoginRecord, error) {
				return []routeros.LoginRecord{{Age: time.Since(o.at), Success: true, Src: o.ip, User: o.user, Via: o.via}}, nil
			}
			s.learn(ctx, o)
		default:
			return
		}
	}
}

// failuresOf: n failed logins from ip, one every step, the last one ago.
func failuresOf(ip string, n int, step, ago time.Duration) []routeros.LoginRecord {
	out := []routeros.LoginRecord{}
	for i := 0; i < n; i++ {
		out = append(out, routeros.LoginRecord{Age: ago + time.Duration(i)*step, Src: netip.MustParseAddr(ip), Via: "ssh"})
	}
	return out
}

func activity(t *testing.T, st *fleet.Store, action string) []string {
	t.Helper()
	log, err := st.ListActivity(context.Background(), nil, 200)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range log {
		if a.Action == action {
			out = append(out, *a.Target+": "+*a.Detail)
		}
	}
	return out
}

func TestABlockNeedsTheRoutersOwnLog(t *testing.T) {
	const ip = "203.0.113.9"
	for name, c := range map[string]struct {
		a, b    []routeros.LoginRecord
		err     error // of both
		blocked bool
	}{
		"both routers have them":            {a: failuresOf(ip, 2, time.Second, 0), b: failuresOf(ip, 1, 0, 0), blocked: true},
		"one router has them all":           {a: failuresOf(ip, 3, time.Second, 0), blocked: true},
		"none has them":                     {},
		"one short":                         {a: failuresOf(ip, 2, time.Second, 0)},
		"somebody else's":                   {a: failuresOf("203.0.113.10", 9, time.Second, 0)},
		"spread over more than the window":  {a: failuresOf(ip, 9, 6*time.Minute, 0)},
		"an attack long ago":                {a: failuresOf(ip, 9, time.Second, 3*time.Hour)},
		"successful logins are no attack":   {a: []routeros.LoginRecord{{Success: true, Src: netip.MustParseAddr(ip)}, {Success: true, Src: netip.MustParseAddr(ip)}, {Success: true, Src: netip.MustParseAddr(ip)}}},
		"the logs cannot be read: no block": {a: failuresOf(ip, 9, time.Second, 0), err: errors.New("timeout")},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			var a, b int64
			s, st, ex, _, _ := autoService(t, 20, func(s *Service) {
				s.Logins = func(_ context.Context, id int64) ([]routeros.LoginRecord, error) {
					if c.err != nil {
						return nil, c.err
					}
					if id == a {
						return c.a, nil
					}
					return c.b, nil
				}
			})
			a = device(t, st, "ok-a", "198.18.0.1", "mayak-ro")
			b = device(t, st, "ok-b", "198.18.0.2", "mayak-ro")
			optIn(t, st, a, b)
			for _, id := range []int64{a, b, a} {
				s.ObserveFrom(ctx, id, time.Now(), "login failure for user admin from "+ip+" via ssh", true)
			}
			said := func() []string { return activity(t, st, "ids-unconfirmed") }
			waitUntil(t, "a decision", func() bool { return len(said()) > 0 || len(activity(t, st, "ids-block")) > 0 })
			ex.mu.Lock()
			runs := len(ex.runs)
			ex.mu.Unlock()
			if c.blocked != (runs == 2) || !c.blocked && runs != 0 {
				t.Errorf("%d writes", runs)
			}
			if c.blocked == (len(said()) > 0) {
				t.Errorf("said %q", said())
			}
			s.flush(ctx)
			list, _ := st.Offenders(ctx, 0)
			if len(list) != 1 || list[0].Confirmed != c.blocked || (list[0].State == "blocked") != c.blocked {
				t.Errorf("listed %+v", list)
			}
		})
	}
}

// Forged messages neither trip the safety stop nor make Mayak read a
// router's log for every address; a real attack among them is blocked.
func TestAFloodOfForgedAttacks(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	reads := 0
	s, st, ex, mode, _ := autoService(t, 2, func(s *Service) {
		s.LogEvery = 300 * time.Millisecond
		s.Logins = func(context.Context, int64) ([]routeros.LoginRecord, error) {
			mu.Lock()
			defer mu.Unlock()
			reads++
			return failuresOf("203.0.113.200", 3, time.Second, 0), nil
		}
	})
	gw := device(t, st, "ok-gw", "198.18.0.1", "mayak-ro")
	optIn(t, st, gw)
	start := time.Now()
	for n := 1; n <= 200; n++ { // the last one is real
		for i := 0; i < 3; i++ {
			s.ObserveFrom(ctx, gw, time.Now(), "login failure for user admin from "+netip.AddrFrom4([4]byte{203, 0, 113, byte(n)}).String()+" via ssh", true)
		}
	}
	waitUntil(t, "the real one blocked", func() bool { return len(activity(t, st, "ids-block")) == 1 })
	most := max(10, int(time.Since(start)/s.LogEvery)+2) // one in LogEvery, however long a slow computer takes
	ex.mu.Lock()
	defer ex.mu.Unlock()
	if len(ex.runs) != 1 || !strings.Contains(ex.runs[0], "203.0.113.200") {
		t.Errorf("writes %q", ex.runs)
	}
	if got := s.Config().Mode; got != "auto" {
		t.Errorf("mode %s (%s)", got, *mode)
	}
	mu.Lock()
	defer mu.Unlock()
	if reads > most {
		t.Errorf("%d readings of one router's log, want %d at most", reads, most)
	}
	if n := len(activity(t, st, "ids-unconfirmed")); n != 1 {
		t.Errorf("told %d times", n)
	}
}

func TestOwnAddressNeedsTheRoutersOwnLog(t *testing.T) {
	ctx := context.Background()
	s, st, _ := testService(t)
	gw := device(t, st, "gw", "198.18.0.9", "mayak-ro")
	s.OwnLogin = func(_ context.Context, _ int64, _ string, at time.Time) bool { return time.Since(at) < 2*time.Minute } // it logged in just now, not an hour ago
	ip := netip.MustParseAddr("203.0.113.70")
	real := routeros.LoginRecord{Success: true, Src: ip, User: "mayak-ro", Via: "ssh"}
	other := func(f func(*routeros.LoginRecord)) []routeros.LoginRecord {
		r := real
		f(&r)
		return []routeros.LoginRecord{r}
	}
	say := func() {
		s.ObserveFrom(ctx, gw, time.Now(), "user mayak-ro logged in from 203.0.113.70 via ssh", true)
		for {
			select {
			case o := <-s.ownQueue():
				s.learn(ctx, o)
			default:
				return
			}
		}
	}
	var answer []routeros.LoginRecord
	var fail error
	s.Logins = func(context.Context, int64) ([]routeros.LoginRecord, error) { return answer, fail }
	for name, list := range map[string][]routeros.LoginRecord{
		"nothing":       nil,
		"another user":  other(func(r *routeros.LoginRecord) { r.User = "admin" }),
		"a failure":     other(func(r *routeros.LoginRecord) { r.Success = false }),
		"other address": other(func(r *routeros.LoginRecord) { r.Src = netip.MustParseAddr("203.0.113.71") }),
		"other service": other(func(r *routeros.LoginRecord) { r.Via = "winbox" }),
		"an hour ago":   other(func(r *routeros.LoginRecord) { r.Age = time.Hour }),
	} {
		answer = list
		// "other address": the router's log is believed, not the message (V4)
		if say(); slices.Contains(s.Learned(), "203.0.113.70") || len(s.Learned()) != 0 && name != "other address" {
			t.Fatalf("%s: learned %v", name, s.Learned())
		}
		s.mu.Lock()
		clear(s.learned)
		s.mu.Unlock()
	}
	answer, fail = []routeros.LoginRecord{real}, errors.New("timeout")
	if say(); len(s.Learned()) != 0 {
		t.Fatal("learned from a log that was not read")
	}
	fail = nil
	if say(); !reflect.DeepEqual(s.Learned(), []string{"203.0.113.70"}) {
		t.Fatalf("learned %v", s.Learned())
	}
	if said := activity(t, st, "ids-unconfirmed"); len(said) != 1 || !strings.Contains(said[0], "not learned as Mayak's own address: gw:") {
		t.Errorf("%q", said)
	}
}

// A login of Mayak itself that the router's log does not show yet is said once
// an hour; an address nobody attacked from is said all the same (2026-12-25).
func TestAnOwnLoginHidesNoAttacker(t *testing.T) {
	ctx := context.Background()
	s, st, _ := testService(t)
	gw := device(t, st, "gw", "198.18.0.9", "mayak-ro")
	s.OwnLogin = func(context.Context, int64, string, time.Time) bool { return true }
	s.Logins = func(context.Context, int64) ([]routeros.LoginRecord, error) { return nil, nil }
	s.ObserveFrom(ctx, gw, time.Now(), "user mayak-ro logged in from 203.0.113.70 via ssh", true)
	s.learn(ctx, <-s.ownQueue())
	attack := func(ip string) {
		s.notConfirmed(ctx, job{ip: netip.MustParseAddr(ip), devices: []int64{gw}}, "not blocked: not in its log")
	}
	attack("203.0.113.97")
	attack("203.0.113.98") // one of the kind an hour, as before
	said := activity(t, st, "ids-unconfirmed")
	if len(said) != 2 || !strings.Contains(strings.Join(said, "|"), "not learned as Mayak's own address") || !strings.Contains(strings.Join(said, "|"), "not blocked: not in its log") {
		t.Errorf("%q", said)
	}
}

func TestCovers(t *testing.T) {
	for _, c := range []struct {
		ip, src string
		want    bool
	}{{"203.0.113.9", "203.0.113.9", true}, {"203.0.113.9", "203.0.113.8", false}, {"2001:db8:1:2::", "2001:db8:1:2:a::1", true},
		{"2001:db8:1:2::", "2001:db8:1:3::1", false}, {"2001:db8:1:2::5", "2001:db8:1:2::6", false}} {
		if got := covers(netip.MustParseAddr(c.ip), netip.MustParseAddr(c.src)); got != c.want {
			t.Errorf("%s of %s: %v", c.src, c.ip, got)
		}
	}
}
