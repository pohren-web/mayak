package ids

import (
	"bufio"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/secret"
	"mayak/internal/store"
)

// Every login line of a CHR 7.24.4 log (topics, a tab, the message): failed
// logins over SSH and REST, Mayak's own logins, logouts.
func TestMatchRealRouterOSLines(t *testing.T) {
	f, err := os.Open("../../test/fixtures/routeros/7.24.4/chr-login/log.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	kinds := map[string]int{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		topics, msg, _ := strings.Cut(strings.TrimRight(sc.Text(), "\r"), "\t")
		e, ok := Match(msg)
		switch {
		case strings.HasPrefix(msg, "login failure"):
			if !ok || e.Kind != "failure" || e.IP.String() != "172.17.0.1" || (e.Via != "ssh" && e.Via != "rest-api") || topics != "system,error,critical" {
				t.Errorf("%q: %+v %v", msg, e, ok)
			}
		case strings.Contains(msg, " logged in from "):
			if !ok || e.Kind != "login" || !strings.HasPrefix(e.User, "mayak-") && e.User != "admin" {
				t.Errorf("%q: %+v %v", msg, e, ok)
			}
		default: // "logged in via api" (no address), "logged out": nothing to count
			if ok {
				t.Errorf("%q matched: %+v", msg, e)
			}
		}
		if ok {
			kinds[e.Kind]++
		}
	}
	if kinds["failure"] < 4 || kinds["login"] < 4 {
		t.Fatalf("kinds %v", kinds)
	}
	for msg, want := range map[string]string{
		"login failure for user admin from 2001:db8::7 via winbox": "failure admin 2001:db8::7 winbox",
		"login failure for user  from 203.0.113.9 via ssh":         "failure  203.0.113.9 ssh",
		"denied winbox/dude connect from 198.51.100.4":             "denied  198.51.100.4 winbox/dude",
		"login failure for user admin from somewhere via ssh":      "",
		"user admin logged in via api":                             "",
	} {
		e, ok := Match(msg)
		got := ""
		if ok {
			got = e.Kind + " " + e.User + " " + e.IP.String() + " " + e.Via
		}
		if got != want {
			t.Errorf("%q: %q, want %q", msg, got, want)
		}
	}
}

func TestWindowTripsOncePerBurst(t *testing.T) {
	var w Window
	ip := netip.MustParseAddr("203.0.113.9")
	t0 := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	span := 10 * time.Minute
	for i := 0; i < 4; i++ {
		if _, trip := w.Add(ip, int64(1+i%2), "admin", "ssh", t0.Add(time.Duration(i)*time.Minute), 5, span); trip {
			t.Fatalf("tripped at %d", i+1)
		}
	}
	b, trip := w.Add(ip, 3, "root", "winbox", t0.Add(4*time.Minute), 5, span)
	if !trip || b.Failures != 5 || !reflect.DeepEqual(b.Devices, []int64{1, 2, 3}) || !reflect.DeepEqual(b.Users, []string{"admin", "root"}) ||
		!reflect.DeepEqual(b.Vias, []string{"ssh", "winbox"}) {
		t.Fatalf("%+v %v", b, trip)
	}
	if _, trip := w.Add(ip, 1, "admin", "ssh", t0.Add(5*time.Minute), 5, span); trip {
		t.Fatal("tripped twice in one burst")
	}
	// slow: 5 failures over 50 minutes never reach 5 in 10
	slow := netip.MustParseAddr("203.0.113.10")
	for i := 0; i < 5; i++ {
		if _, trip := w.Add(slow, 1, "admin", "ssh", t0.Add(time.Duration(i)*12*time.Minute), 5, span); trip {
			t.Fatal("a slow source tripped")
		}
	}
	w.Sweep(t0.Add(2*time.Hour), span)
	if len(w.hits) != 0 {
		t.Fatalf("sweep left %d", len(w.hits))
	}
}

func TestAllowedAndParseCIDR(t *testing.T) {
	manual := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	own := map[netip.Addr]bool{netip.MustParseAddr("203.0.113.1"): true}
	for ip, want := range map[string]string{
		"10.1.2.3": "private", "172.31.0.9": "private", "192.168.88.10": "private", "100.64.1.1": "private", "127.0.0.1": "private",
		"fd00::5": "private", "fe80::1": "private", "198.51.100.77": "whitelist", "203.0.113.1": "own", "203.0.113.2": "",
		"2001:db8::1": "", "8.8.8.8": "",
	} {
		if got := Allowed(netip.MustParseAddr(ip), manual, own); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
	for in, want := range map[string]string{"203.0.113.7": "203.0.113.7/32", " 2001:db8::/32 ": "2001:db8::/32", "198.51.100.0/24": "198.51.100.0/24"} {
		if p, err := ParseCIDR(in); err != nil || p.String() != want {
			t.Errorf("%q: %v %v", in, p, err)
		}
	}
	for _, bad := range []string{"", "x", "198.51.100.1/24", "0.0.0.0/0", "10.0.0.0/7", "::/0", "fe80::1%eth0"} {
		if _, err := ParseCIDR(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func testService(t *testing.T) (*Service, *fleet.Store, *[]string) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	told := &[]string{}
	s := &Service{Store: st, Config: func() Config {
		return Config{Mode: "audit", Threshold: 3, Window: 10 * time.Minute, Timeout: 72 * time.Hour}
	}, OnDetect: func(ip string, failures, routers int, vias []string) {
		*told = append(*told, ip)
	}, LogEvery: time.Millisecond}
	s.Logins = honest(s)
	return s, st, told
}

func device(t *testing.T, st *fleet.Store, name, host, user string) int64 {
	t.Helper()
	pw := "x"
	id, err := st.CreateDevice(context.Background(), fleet.DeviceInput{Name: &name, Host: &host, Username: &user, Password: &pw})
	if err != nil {
		t.Fatal(err)
	}
	// as an admin of all sites added it, and as its log showed Mayak's own
	// login: without that its word counts for no block (queue 85, V4, V5)
	if err := st.SetIDSSource(context.Background(), []int64{id}, true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetWriteAllowed(context.Background(), []int64{id}, true); err != nil { // marked by an admin (queue 138)
		t.Fatal(err)
	}
	if err := st.SaveOwnOn(context.Background(), id, time.Now().UnixMilli(), "192.0.2.200"); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestServiceListsOffendersButNeverItself(t *testing.T) {
	ctx := context.Background()
	s, st, told := testService(t)
	a := device(t, st, "gw-a", "198.18.0.1", "mayak-ro")
	b := device(t, st, "gw-b", "198.18.0.2", "mayak-ro")
	now := time.Now()
	at := func(i int) time.Time { return now.Add(time.Duration(i) * time.Second) }

	// Mayak's own record of its logins: on gw-a as mayak-ro at at(0) only
	s.OwnLogin = func(_ context.Context, dev int64, user string, when time.Time) bool {
		return dev == a && user == "mayak-ro" && when.Equal(at(0))
	}
	// a "logged in" message of its account that Mayak did not make — on
	// another router, or at another time — teaches nothing (REVIEW R2)
	s.Observe(ctx, b, at(0), "user mayak-ro logged in from 203.0.113.99 via ssh")
	s.Observe(ctx, a, at(30), "user mayak-ro logged in from 203.0.113.98 via ssh")
	// Mayak logs in from 203.0.113.250: that address is its own from now on
	s.Observe(ctx, a, at(0), "user mayak-ro logged in from 203.0.113.250 via ssh")
	settle(ctx, s)
	for i := 1; i <= 5; i++ {
		s.Observe(ctx, a, at(i), "login failure for user admin from 203.0.113.250 via ssh")   // own address
		s.Observe(ctx, b, at(i), "login failure for user mayak-ro from 203.0.113.66 via ssh") // own account
		s.Observe(ctx, b, at(i), "login failure for user admin from 192.168.1.20 via winbox") // private
		s.Observe(ctx, a, at(i), "denied winbox/dude connect from 203.0.113.77")              // not counted by default
	}
	if len(*told) != 0 {
		t.Fatalf("told %v", *told)
	}
	// an attacker on two routers: listed at the third failure, told once
	s.Observe(ctx, a, at(10), "login failure for user admin from 203.0.113.9 via ssh")
	s.Observe(ctx, b, at(11), "login failure for user root from 203.0.113.9 via winbox")
	s.Observe(ctx, a, at(12), "login failure for user admin from 203.0.113.9 via ssh")
	s.Observe(ctx, a, at(13), "login failure for user support from 203.0.113.9 via ssh")
	if !reflect.DeepEqual(*told, []string{"203.0.113.9"}) {
		t.Fatalf("told %v", *told)
	}
	s.flush(ctx)
	list, err := st.Offenders(ctx, now.UnixMilli())
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	o := list[0]
	if o.Failures != 4 || !reflect.DeepEqual(o.Devices, []int64{a, b}) || !reflect.DeepEqual(o.Users, []string{"admin", "root", "support"}) ||
		!reflect.DeepEqual(o.Vias, []string{"ssh", "winbox"}) || o.State != "detected" || o.Until < now.Add(71*time.Hour).UnixMilli() {
		t.Fatalf("%+v", o)
	}
	if got := s.Learned(); !reflect.DeepEqual(got, []string{"203.0.113.250"}) {
		t.Fatalf("learned %v", got)
	}

	// whitelisted later: forgotten, and not counted again
	if _, err := st.AddWhitelist(ctx, "203.0.113.0/24", "test"); err != nil {
		t.Fatal(err)
	}
	s.Reload(ctx)
	if list, _ := st.Offenders(ctx, 0); len(list) != 0 {
		t.Fatalf("still listed: %+v", list)
	}
	for i := 0; i < 5; i++ {
		s.Observe(ctx, a, at(20+i), "login failure for user admin from 203.0.113.9 via ssh")
	}
	if len(*told) != 1 {
		t.Fatalf("told %v", *told)
	}
}

// Mayak's own login is its account on that router over its method: the
// same name over Winbox, or on a router polled with another account, is an
// attack like any other ("admin" is the name guessed most).
func TestOwnLoginIsPerRouterAndMethod(t *testing.T) {
	ctx := context.Background()
	s, st, told := testService(t)
	a := device(t, st, "gw-a", "198.18.0.1", "admin") // polled as admin over SSH
	b := device(t, st, "gw-b", "198.18.0.2", "mayak-ro")
	now := time.Now()
	for i := 0; i < 3; i++ {
		s.Observe(ctx, a, now, "login failure for user admin from 203.0.113.20 via ssh") // its own login on a: not counted
	}
	for i := 0; i < 3; i++ {
		s.Observe(ctx, a, now, "login failure for user admin from 203.0.113.21 via winbox") // not how it logs in
		s.Observe(ctx, b, now, "login failure for user admin from 203.0.113.22 via ssh")    // not its account on b
	}
	if !reflect.DeepEqual(*told, []string{"203.0.113.21", "203.0.113.22"}) {
		t.Fatalf("told %v", *told)
	}
	s.Observe(ctx, b, now, "user admin logged in from 203.0.113.23 via ssh") // not Mayak on b: not learned
	settle(ctx, s)
	if got := s.Learned(); len(got) != 0 {
		t.Fatalf("learned %v", got)
	}
}

// REVIEW R5: Mayak's learned address survives a restart (it is kept in
// the database), and the run-as account of a run going on on a router is
// Mayak's own there — a typo in its password is no attack.
func TestLearnedSurvivesARestartAndRunAsIsOwn(t *testing.T) {
	ctx := context.Background()
	s, st, told := testService(t)
	a := device(t, st, "gw-a", "198.18.0.1", "mayak-ro")
	b := device(t, st, "gw-b", "198.18.0.2", "mayak-ro")
	now := time.Now()
	at := func(i int) time.Time { return now.Add(time.Duration(i) * time.Second) }
	s.OwnLogin = func(context.Context, int64, string, time.Time) bool { return true }
	s.Observe(ctx, a, at(0), "user mayak-ro logged in from 203.0.113.250 via ssh")
	settle(ctx, s)

	restarted := &Service{Store: st, Config: s.Config, OnDetect: s.OnDetect}
	if got := restarted.Learned(); !reflect.DeepEqual(got, []string{"203.0.113.250"}) {
		t.Fatalf("learned after a restart: %v", got)
	}
	for i := 1; i <= 5; i++ {
		restarted.Observe(ctx, b, at(i), "login failure for user admin from 203.0.113.250 via ssh")
	}
	if len(*told) != 0 {
		t.Fatalf("Mayak's own address counted after a restart: %v", *told)
	}

	restarted.RunAs = func(dev int64, user string) bool { return dev == a && user == "bulk-ops" }
	for i := 1; i <= 5; i++ {
		restarted.Observe(ctx, a, at(10+i), "login failure for user bulk-ops from 203.0.113.251 via ssh")
	}
	if len(*told) != 0 {
		t.Fatalf("a run-as typo counted as an attack: %v", *told)
	}
	for i := 1; i <= 3; i++ { // the same name on a router the run does not touch: counted
		restarted.Observe(ctx, b, at(20+i), "login failure for user bulk-ops from 203.0.113.252 via ssh")
	}
	if !reflect.DeepEqual(*told, []string{"203.0.113.252"}) {
		t.Fatalf("told %v", *told)
	}
}
