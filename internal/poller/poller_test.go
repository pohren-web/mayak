package poller

import (
	"context"
	"errors"
	"testing"
	"time"

	"mayak/internal/fleet"
)

// REVIEW SEC-16: never contact demo devices outside the mock provider.
func TestIsDemo(t *testing.T) {
	cases := map[string]struct {
		host string
		tags []string
		want bool
	}{
		"tag demo":           {"10.0.0.1", []string{"demo"}, true},
		"tag Demo (case)":    {"10.0.0.1", []string{" Demo "}, true},
		"TEST-NET-1":         {"192.0.2.99", nil, true},
		"TEST-NET-2":         {"198.51.100.7", nil, true},
		"TEST-NET-3":         {"203.0.113.249", nil, true},
		"IPv6 documentation": {"[2001:db8::1]", nil, true},
		"private LAN":        {"192.168.88.1", nil, false},
		"public":             {"1.1.1.1", []string{"gateway"}, false},
		"DNS name":           {"router.example.net", nil, false},
		"near miss":          {"192.0.3.1", []string{"demo-like"}, false},
	}
	for name, c := range cases {
		if got := IsDemo(fleet.Target{Host: c.host, Tags: c.tags}); got != c.want {
			t.Errorf("%s: IsDemo(%q, %v) = %v", name, c.host, c.tags, got)
		}
	}
}

// The simulator is deterministic per device (same board, version, serial on
// every poll) and ~6% of devices are offline, like the v0.2.0 mock.
func TestMockDeterministic(t *testing.T) {
	m := Mock{}
	offline := 0
	for id := int64(1); id <= 500; id++ {
		tg := fleet.Target{ID: id, Host: "192.0.2.1"}
		a, b := m.Probe(context.Background(), tg), m.Probe(context.Background(), tg)
		if a.Status != b.Status {
			t.Fatalf("device %d: status flips %s/%s", id, a.Status, b.Status)
		}
		if a.Status == "offline" {
			offline++
			continue
		}
		if *a.Board != *b.Board || *a.RouterOS != *b.RouterOS || *a.Serial != *b.Serial {
			t.Fatalf("device %d: identity not stable", id)
		}
		if len(a.Interfaces) == 0 || *a.CPU < 0 || *a.Memory < 0 {
			t.Fatalf("device %d: implausible snapshot %+v", id, a)
		}
	}
	if offline < 10 || offline > 60 {
		t.Fatalf("%d of 500 offline, expected about 6%%", offline)
	}
}

// SPEC M16.5: a read the router refused is not asked again with every poll —
// until its RouterOS version changes, or a day has passed.
// A cAP ac has no /system health: RouterOS answers over SSH with exit status
// 0 and the error as text, and logs a script error each time. That read is
// not asked again; others are, and a good answer is passed through.
func TestTextRefusalIsNotAskedAgain(t *testing.T) {
	const health = "/system health print without-paging"
	const uptime = ":put [/system resource get uptime]"
	asked := map[string]int{}
	ask := func(cmd string) (string, error) {
		asked[cmd]++
		if cmd == health {
			return "bad command name health (line 1 column 9)\r\n", nil
		}
		return "1d\n", nil
	}
	x := &extras{}
	for i := 0; i < 3; i++ {
		run := refusing(x, "7.24.5", ask) // every poll wraps again
		if out, err := run(health); err == nil || out != "" {
			t.Fatalf("poll %d: refused read gave out=%q err=%v", i, out, err)
		}
		if out, err := run(uptime); err != nil || out != "1d\n" {
			t.Fatalf("poll %d: good read gave out=%q err=%v", i, out, err)
		}
	}
	if asked[health] != 1 {
		t.Fatalf("/system health asked %d times in 3 polls, want 1", asked[health])
	}
	if asked[uptime] != 3 {
		t.Fatalf("good read asked %d times in 3 polls, want 3", asked[uptime])
	}
	if _, err := refusing(x, "7.25.1", ask)(health); errors.Is(err, errNotAsked) {
		t.Fatal("not asked again after an upgrade")
	}
}

func TestRefusedReadIsNotAskedAgain(t *testing.T) {
	x := &extras{}
	now := time.Now()
	const cmd = "/system routerboard print without-paging"
	if x.refused(cmd, "7.24.4", now) {
		t.Fatal("refused before it was asked")
	}
	x.refuse(cmd, "7.24.4", now)
	if !x.refused(cmd, "7.24.4", now.Add(time.Hour)) {
		t.Fatal("asked again an hour later")
	}
	if x.refused("/system health print without-paging", "7.24.4", now) {
		t.Fatal("another read counted as refused")
	}
	if x.refused(cmd, "7.24.5", now.Add(time.Hour)) {
		t.Fatal("not asked again after an upgrade")
	}
	if x.refused(cmd, "7.24.4", now.Add(refusedFor)) {
		t.Fatal("not asked again a day later")
	}
}
