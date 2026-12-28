package ids

// Queue 81: what a router lacks for a block to follow from its messages.
// Queue 82: the measurement in audit mode counts what auto mode would block.

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

func TestLacks(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) int64 { return now.Add(-d).UnixMilli() }
	fine := fleet.Heard{TrustedAt: ago(time.Hour), LoginAt: ago(48 * time.Hour), LogAt: ago(time.Hour), OwnAt: ago(200 * time.Hour)}
	with := func(f func(*fleet.Heard)) fleet.Heard { h := fine; f(&h); return h }
	for name, c := range map[string]struct {
		method, status string
		h              fleet.Heard
		want           []string
	}{
		"nothing":                     {"ssh", "online", fine, []string{}},
		"nothing over REST":           {"rest", "online", fine, []string{}},
		"never heard of":              {"ssh", "online", fleet.Heard{}, []string{LackSyslog, LackLogAsked}},
		"silent for a month":          {"ssh", "online", with(func(h *fleet.Heard) { h.TrustedAt = ago(720 * time.Hour) }), []string{LackSyslog}},
		"UDP or another format":       {"ssh", "online", with(func(h *fleet.Heard) { h.TrustedAt, h.OtherAt = 0, ago(time.Minute) }), []string{LackTrusted}},
		"went back to UDP":            {"ssh", "online", with(func(h *fleet.Heard) { h.TrustedAt, h.OtherAt = ago(30*time.Hour), ago(time.Minute) }), []string{LackTrusted}},
		"both ways":                   {"ssh", "online", with(func(h *fleet.Heard) { h.OtherAt = ago(time.Minute) }), []string{}},
		"no login message":            {"ssh", "online", with(func(h *fleet.Heard) { h.LoginAt = 0 }), []string{LackLogin}},
		"its log refuses":             {"ssh", "online", with(func(h *fleet.Heard) { h.LogError = "no" }), []string{LackLogUnread}},
		"SNMP: the log is not a step": {"snmp", "online", fleet.Heard{TrustedAt: ago(0), LoginAt: ago(0)}, []string{LackSNMP}},
		"offline":                     {"ssh", "offline", fine, []string{LackOffline}},
		// queue 85: a log read long ago, or one without a login of Mayak itself
		"its log read long ago":   {"ssh", "online", with(func(h *fleet.Heard) { h.LogAt = ago(200 * time.Hour) }), []string{LackLogAsked}},
		"Mayak never seen in it":  {"ssh", "online", with(func(h *fleet.Heard) { h.OwnAt = 0 }), []string{LackOwn}},
		"Mayak seen a season ago": {"ssh", "online", with(func(h *fleet.Heard) { h.OwnAt = ago(2000 * time.Hour) }), []string{LackOwn}},
	} {
		if got := Lacks(&fleet.Device{Method: c.method, Status: c.status, IDSSource: true}, c.h, now); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if got := Lacks(&fleet.Device{Method: "ssh", Status: "online"}, fine, now); !reflect.DeepEqual(got, []string{LackSource}) {
		t.Errorf("nobody stands behind it: %q", got)
	}
}

// CEF is sent since RouterOS 7.18 (queue 84): an older router is updated
// first, no command helps it. An unknown version is not held against it.
func TestLacksVersion(t *testing.T) {
	now := time.Now()
	h := fleet.Heard{OtherAt: now.UnixMilli(), LogAt: now.UnixMilli(), OwnAt: now.UnixMilli()}
	for v, want := range map[string][]string{
		"7.17.2 (stable)": {LackTrusted, LackVersion}, "6.49.10 (long-term)": {LackTrusted, LackVersion},
		"7.18 (stable)": {LackTrusted}, "7.24.4 (stable)": {LackTrusted}, "": {LackTrusted}, "SwOS": {LackTrusted},
	} {
		if got := Lacks(&fleet.Device{Method: "ssh", Status: "online", IDSSource: true, RouterOS: &v}, h, now); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %q, want %q", v, got, want)
		}
	}
	old := "7.17.2 (stable)"
	h.TrustedAt, h.LoginAt = h.OtherAt, h.OtherAt // its messages prove that it can
	if got := Lacks(&fleet.Device{Method: "ssh", Status: "online", IDSSource: true, RouterOS: &old}, h, now); len(got) != 0 {
		t.Errorf("trusted: %q", got)
	}
}

func TestHowTheMessagesCameIsKept(t *testing.T) {
	ctx := context.Background()
	s, st, _ := testService(t)
	gw := device(t, st, "gw", "198.18.0.1", "mayak-ro")
	s.Config = func() Config { return Config{Mode: "off"} } // looked at before the watch is on, too
	heard := func() fleet.Heard {
		all, err := st.HeardAll(ctx)
		if err != nil {
			t.Fatal(err)
		}
		h := all[gw]
		h.OwnAt, h.OwnIP = 0, "" // set by device()
		return h
	}
	t0 := time.UnixMilli(1_800_000_000_000)
	const fail = "login failure for user admin from 203.0.113.9 via ssh"
	proof := Proof{CEF: true, Outcome: "failure", Src: "203.0.113.9"}
	s.ObserveSyslog(ctx, gw, t0, "link up", Proof{}, true) // TCP, not CEF
	if h := heard(); h != (fleet.Heard{OtherAt: t0.UnixMilli()}) {
		t.Fatalf("%+v", h)
	}
	s.ObserveSyslog(ctx, gw, t0, "link up", Proof{CEF: true}, true)
	s.ObserveSyslog(ctx, gw, t0, fail, proof, false) // CEF over UDP proves nothing
	if h := heard(); h.TrustedAt != t0.UnixMilli() || h.LoginAt != 0 {
		t.Fatalf("%+v", h)
	}
	s.ObserveSyslog(ctx, gw, t0.Add(time.Minute), fail, proof, true)
	if h := heard(); h.LoginAt != t0.Add(time.Minute).UnixMilli() || h.TrustedAt != t0.UnixMilli() {
		t.Fatalf("the first login at once, the rest every ten minutes: %+v", h)
	}
	s.ObserveSyslog(ctx, gw, t0.Add(11*time.Minute), "link up", Proof{CEF: true}, true)
	if h := heard(); h.TrustedAt != t0.Add(11*time.Minute).UnixMilli() {
		t.Fatalf("%+v", h)
	}
	// a restart forgets the memory, not the table; an older time never wins
	s.heard = nil
	s.ObserveSyslog(ctx, gw, t0, "link up", Proof{CEF: true}, true)
	if h := heard(); h.TrustedAt != t0.Add(11*time.Minute).UnixMilli() || h.LoginAt == 0 {
		t.Fatalf("%+v", h)
	}

	// reading its log: kept with what went wrong, and right again
	s.Logins = func(context.Context, int64) ([]routeros.LoginRecord, error) { return nil, errors.New("refused") }
	s.AskLog(ctx, gw)
	if h := heard(); h.LogAt == 0 || h.LogError != "refused" {
		t.Fatalf("%+v", h)
	}
	s.Logins = func(context.Context, int64) ([]routeros.LoginRecord, error) { return nil, nil }
	s.AskLog(ctx, gw)
	read := heard()
	if read.LogError != "" {
		t.Fatalf("%+v", read)
	}
	s.Logins = func(context.Context, int64) ([]routeros.LoginRecord, error) { return nil, errOffline }
	s.AskLog(ctx, gw)
	if h := heard(); h != read {
		t.Fatalf("offline says nothing of its log: %+v", h)
	}
}

// numbers: listed, reported, in the routers' logs - of all hours.
func numbers(t *testing.T, st *fleet.Store) [3]int {
	t.Helper()
	hours, err := st.OffenderHours(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	var n [3]int
	for _, h := range hours {
		n[0] += h.Listed
		n[1] += h.Reported
		n[2] += h.InLogs
	}
	return n
}

func TestAuditCountsWhatAutoWouldBlock(t *testing.T) {
	const real, forged = "203.0.113.200", "203.0.113.7"
	for _, mode := range []string{"audit", "auto"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			s, st, ex, now, _ := autoService(t, 20, func(s *Service) {
				s.Logins = func(context.Context, int64) ([]routeros.LoginRecord, error) {
					return failuresOf(real, 3, time.Second, 0), nil
				}
				if mode == "audit" {
					s.Blocker = nil // as on a read-only installation
				}
			})
			if mode == "audit" {
				s.Pause()
			}
			_ = now
			gw := device(t, st, "ok-gw", "198.18.0.1", "mayak-ro")
			optIn(t, st, gw)
			s.Reload(ctx) // as the page does: the worker may have read the routers before
			burst := func(ip string, at time.Time) {
				for i := 0; i < 3; i++ {
					s.ObserveFrom(ctx, gw, at, "login failure for user admin from "+ip+" via ssh", true)
				}
			}
			burst(real, time.Now())
			burst(forged, time.Now())
			waitUntil(t, "both looked up", func() bool { return numbers(t, st) == [3]int{2, 2, 1} && len(activity(t, st, "ids-unconfirmed")) == 1 })
			// it goes on after a pause: still one block, and one in the numbers
			s.sure.Forget(netip.MustParseAddr(real))
			burst(real, time.Now())
			time.Sleep(100 * time.Millisecond)
			if n := numbers(t, st); n != [3]int{2, 2, 1} {
				t.Errorf("listed, reported, in the logs: %v", n)
			}
			list, err := st.Offenders(ctx, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, o := range list {
				if o.InLogs != (o.IP == real) || o.Confirmed != (o.IP == real) {
					t.Errorf("%+v", o)
				}
			}
			ex.mu.Lock()
			defer ex.mu.Unlock()
			if want := map[string]int{"audit": 0, "auto": 1}[mode]; len(ex.runs) != want {
				t.Errorf("%d writes, want %d", len(ex.runs), want)
			}
		})
	}
}

// An hour begun before the routers were asked keeps its old meaning.
func TestHoursCountedBeforeStayApart(t *testing.T) {
	ctx := context.Background()
	_, st, _ := testService(t)
	at := time.Now().UnixMilli()
	if _, err := st.DB.Exec("INSERT INTO ids_hourly (hour, listed, confirmed) VALUES (?, 4, 3)", at/3600000); err != nil {
		t.Fatal(err)
	}
	if err := st.CountOffender(ctx, at, 1, 1, 1); err != nil {
		t.Fatal(err)
	}
	if err := st.CountOffender(ctx, at+3600000, 1, 1, 1); err != nil {
		t.Fatal(err)
	}
	h, err := st.OffenderHours(ctx, 0)
	if err != nil || len(h) != 2 {
		t.Fatal(h, err)
	}
	if h[0].Asked || h[0].Reported != 4 || h[0].Listed != 5 || !h[1].Asked || h[1].InLogs != 1 {
		t.Errorf("%+v", h)
	}
}
