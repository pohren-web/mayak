package alerts

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/secret"
	"mayak/internal/store"
)

type events []map[string]any

func (e *events) Publish(ev poller.Event) { *e = append(*e, ev.Payload) }

func (e events) summary() string {
	var b []string
	for _, p := range e {
		b = append(b, p["metric"].(string)+":"+p["state"].(string))
	}
	return strings.Join(b, " ")
}

func setup(t *testing.T) (*fleet.Store, fleet.Target) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	st := &fleet.Store{DB: db, Box: box, DefaultSSHPort: 22, DefaultAPIPort: 443}
	name, host := "r1", "10.9.0.1"
	id, err := st.CreateDevice(context.Background(), fleet.DeviceInput{Name: &name, Host: &host})
	if err != nil {
		t.Fatal(err)
	}
	return st, fleet.Target{ID: id, Name: name, Host: host}
}

func sample(cpu float64) fleet.Snapshot {
	mem := 10.0
	return fleet.Snapshot{Status: "online", CPU: &cpu, Memory: &mem}
}

func TestSamplesInARow(t *testing.T) {
	st, tg := setup(t)
	var got events
	limits := Limits{Values: map[string]int{"cpu": 90, "memory": 90}, Samples: 3}
	w := &Watcher{Store: st, Pub: &got, Limits: func() Limits { return limits }}
	ctx := context.Background()
	feed := func(values ...float64) {
		for _, v := range values {
			w.Observe(ctx, tg, sample(v))
		}
	}
	feed(95, 95, 50, 95, 95) // a dip starts the count again
	if len(got) != 0 {
		t.Fatalf("fired early: %s", got.summary())
	}
	w.Observe(ctx, tg, fleet.Snapshot{Status: "offline"}) // no sample
	feed(95)
	if got.summary() != "cpu:exceeded" || got[0]["value"] != 95.0 || got[0]["threshold"] != 90 {
		t.Fatalf("after three in a row: %v", got)
	}
	if a, _ := st.Alerts(ctx); len(a) != 1 || a[0].Metric != "cpu" {
		t.Fatalf("stored: %v", a)
	}
	feed(95, 99, 40, 40, 95, 40, 40) // still on; a spike starts the recovery count again
	if len(got) != 1 {
		t.Fatalf("recovered early: %s", got.summary())
	}
	feed(40)
	if got.summary() != "cpu:exceeded cpu:recovered" {
		t.Fatalf("recovery: %s", got.summary())
	}
	if a, _ := st.Alerts(ctx); len(a) != 0 {
		t.Fatalf("still stored: %v", a)
	}
}

func TestOwnLimitOffAndARestart(t *testing.T) {
	st, tg := setup(t)
	ctx := context.Background()
	var got events
	limits := Limits{Values: map[string]int{"cpu": 90, "memory": 90}, Samples: 2}
	tg.Thresholds = map[string]int{"cpu": 20} // its own, lower
	w := &Watcher{Store: st, Pub: &got, Limits: func() Limits { return limits }}
	w.Observe(ctx, tg, sample(30))
	w.Observe(ctx, tg, sample(30))
	if got.summary() != "cpu:exceeded" {
		t.Fatalf("its own limit: %s", got.summary())
	}

	// a restart: the alert is still on, the recovery is told
	got = nil
	w2 := &Watcher{Store: st, Pub: &got, Limits: func() Limits { return limits }}
	w2.Observe(ctx, tg, sample(30))
	w2.Observe(ctx, tg, sample(30))
	if len(got) != 0 {
		t.Fatalf("fired again after a restart: %s", got.summary())
	}
	// switched off for this device: the open alert ends at once, and nothing fires
	tg.Thresholds = map[string]int{"cpu": 0}
	w2.Observe(ctx, tg, sample(99))
	w2.Observe(ctx, tg, sample(99))
	w2.Observe(ctx, tg, sample(99))
	if got.summary() != "cpu:recovered" || got[0]["reason"] != "the threshold was switched off" {
		t.Fatalf("switched off: %v", got)
	}
	if Limit(tg, limits.Values, "memory") != 90 || Limit(tg, limits.Values, "temperature") != 0 {
		t.Fatal("a missing own limit takes the global one")
	}
}

// SPEC M17.6: an address list at or above its limit is an alert at the first
// count, under it again it recovers; a list no longer counted ends its alert;
// a poll without counts changes nothing.
func TestAddressLists(t *testing.T) {
	st, tg := setup(t)
	var got events
	limits := map[string]int{"ddos": 100}
	w := &Watcher{Store: st, Pub: &got, Limits: func() Limits { return Limits{Samples: 3, Lists: limits} }}
	ctx := context.Background()
	poll := func(lists map[string]int) {
		s := sample(1)
		s.AddressLists = lists
		w.Observe(ctx, tg, s)
	}
	poll(map[string]int{"ddos": 99})
	poll(map[string]int{"ddos": 100})
	poll(nil)
	poll(map[string]int{"ddos": 150})
	if got.summary() != "addrlist:ddos:exceeded" {
		t.Fatalf("events: %s", got.summary())
	}
	if a, _ := st.Alerts(ctx); len(a) != 1 || a[0].Metric != "addrlist:ddos" || a[0].Value != 100 || a[0].Threshold != 100 {
		t.Fatalf("stored: %+v", a)
	}
	poll(map[string]int{"ddos": 20})
	if got.summary() != "addrlist:ddos:exceeded addrlist:ddos:recovered" {
		t.Fatalf("events: %s", got.summary())
	}
	poll(map[string]int{"ddos": 500})
	limits = map[string]int{}
	poll(nil)
	if got.summary() != "addrlist:ddos:exceeded addrlist:ddos:recovered addrlist:ddos:exceeded addrlist:ddos:recovered" {
		t.Fatalf("events: %s", got.summary())
	}
	if a, _ := st.Alerts(ctx); len(a) != 0 {
		t.Fatalf("left: %+v", a)
	}
	if Describe("addrlist:ddos", 120.0) != "address list ddos: 120 entries" || Unit("addrlist:ddos") != "entries" {
		t.Fatal("describe")
	}
}

// Queue 63, 65: free storage under its floor for N polls; the clock and the
// pools at once; a device's own limit, 0 = off; a pool no server uses any
// more ends its alert.
func TestRouterState(t *testing.T) {
	st, tg := setup(t)
	var got events
	limits := Limits{Values: map[string]int{"storage": 512, "bad-blocks": 5, "clock": 60, "pool": 90}, Samples: 2}
	w := &Watcher{Store: st, Pub: &got, Limits: func() Limits { return limits }}
	see := func(want string, snap fleet.Snapshot) {
		t.Helper()
		got = nil
		snap.Status = "online"
		w.Observe(context.Background(), tg, snap)
		if got.summary() != want {
			t.Fatalf("got %q, want %q", got.summary(), want)
		}
	}
	kib := func(n int64, bad float64) fleet.Snapshot {
		return fleet.Snapshot{Storage: &fleet.StorageSnap{Free: n << 10, Total: 16 << 20, BadBlocks: &bad}}
	}
	clock := func(s int64) fleet.Snapshot { return fleet.Snapshot{Clock: &fleet.ClockSnap{Offset: &s}} }
	pool := func(name string, used int) fleet.Snapshot {
		return fleet.Snapshot{Pools: []fleet.PoolSnap{{Name: name, Total: 100, Used: used}}}
	}
	see("", kib(511, 0))
	see("storage:exceeded", kib(100, 0))
	see("", fleet.Snapshot{}) // not read: no sample
	see("", kib(512, 5))
	see("storage:recovered bad-blocks:exceeded", kib(513, 5.1))
	see("", clock(-60))
	see("clock:exceeded", clock(-61))
	see("", clock(3600))
	see("clock:recovered", clock(1))
	see("", pool("lan", 89))
	see("pool:lan:exceeded", pool("lan", 90))
	see("pool:lan:recovered", pool("guest", 10))
	see("pool:guest:exceeded", pool("guest", 100))
	tg.Thresholds = map[string]int{"pool": 0}
	see("pool:guest:recovered", pool("guest", 100))

	// a restart keeps what is on
	see("clock:exceeded", clock(900))
	w = &Watcher{Store: st, Pub: &got, Limits: w.Limits}
	see("", clock(900))
	see("clock:recovered", clock(0))
	for in, want := range map[string]string{Describe("clock", -61.0): "clock 61 s behind", Describe("storage", 100.0): "free storage 100 KiB",
		Describe("pool:lan", 90.0): "DHCP pool lan: 90 % in use", Describe("bad-blocks", 5.1): "bad flash blocks 5.1 %", Describe("clock", nil): "clock"} {
		if in != want {
			t.Errorf("%q, want %q", in, want)
		}
	}
}

func linkSample(sent, received int, rtt, jitter float64) fleet.LinkProbe {
	return fleet.LinkProbe{State: "answers", Sent: &sent, Received: &received, RTT: &rtt, Jitter: &jitter, Pairs: max(received-1, 0), Comment: "WAN1"}
}

// Queue 92: an uplink is judged by its last N probes together; the alert
// ends after N probes in a row at which they were within the limit.
func TestUplinkQuality(t *testing.T) {
	st, tg := setup(t)
	ctx := context.Background()
	var got events
	limits := Limits{Values: map[string]int{"uplink-loss": 10, "uplink-rtt": 150, "uplink-jitter": 0}, Samples: 3, Links: true}
	w := &Watcher{Store: st, Pub: &got, Limits: func() Limits { return limits }}
	probe := func(p fleet.LinkProbe) { w.ObserveLinks(ctx, tg, map[string]fleet.LinkProbe{"ether1": p}) }
	feed := func(want string, received ...int) {
		t.Helper()
		got = nil
		for _, n := range received {
			probe(linkSample(10, n, 20, 500))
		}
		if got.summary() != want {
			t.Errorf("after %v of 10: %q, want %q", received, got.summary(), want)
		}
	}
	feed("", 5, 5) // two probes are not enough
	probe(fleet.LinkProbe{State: "unknown"})
	feed("uplink-loss:ether1:exceeded", 10) // 10 lost of 30, whatever this one
	if p := got[0]; p["value"] != 33.3 || p["threshold"] != 10 || p["samples"] != 3 || p["interface"] != "ether1" || p["comment"] != "WAN1" {
		t.Errorf("told: %v", p)
	}
	feed("", 9, 9, 9, 8, 9) // over 10 % of the last 30: yes, no, no, yes, yes
	feed("", 10, 10)
	feed("uplink-loss:ether1:recovered", 10) // the third in a row within the limit
	feed("", 7, 10, 10, 10)                  // one bad probe: 3 of 30

	// a silent provider is told on its own: the count starts again after it
	silent := func() { probe(fleet.LinkProbe{State: "silent"}) }
	silent()
	feed("", 6, 6)
	silent()
	feed("", 6, 6)
	feed("uplink-loss:ether1:exceeded", 6)
	w.ObserveLinks(ctx, tg, map[string]fleet.LinkProbe{}) // the link is down: nothing is told
	if a, _ := st.Alerts(ctx); len(a) != 1 || a[0].Metric != "uplink-loss:ether1" || a[0].Value != 40 {
		t.Fatalf("stored: %+v", a)
	}

	// the delay, of the replies; a limit of the device's own
	got = nil
	tg.Thresholds = map[string]int{"uplink-loss": 0, "uplink-rtt": 40}
	w.Observe(ctx, tg, fleet.Snapshot{Status: "online", Interfaces: []fleet.IfaceSnap{{Name: "ether1", Comment: "WAN1", Uplink: true, Running: true}}})
	for range 3 {
		probe(linkSample(10, 9, 60, 1))
	}
	if got.summary() != "uplink-loss:ether1:recovered uplink-rtt:ether1:exceeded" || got[0]["reason"] == nil || got[1]["value"] != 60.0 {
		t.Errorf("its own limits: %v", got)
	}

	// after a restart the open alert is known: neither told twice nor forgotten
	w = &Watcher{Store: st, Pub: &got, Limits: func() Limits { return limits }}
	got = nil
	for range 3 {
		probe(linkSample(10, 10, 60, 1))
	}
	if len(got) != 0 {
		t.Errorf("told again: %v", got)
	}
	for range 3 {
		probe(linkSample(10, 10, 10, 1))
	}
	if got.summary() != "" { // 3 probes at 10 ms push the others out only now
		t.Errorf("recovered early: %v", got)
	}
	probe(linkSample(10, 10, 10, 1))
	if got.summary() != "uplink-rtt:ether1:recovered" {
		t.Errorf("not recovered: %v", got)
	}
}

// The alert ends with what it is about.
func TestUplinkQualityEnds(t *testing.T) {
	st, tg := setup(t)
	ctx := context.Background()
	clock := time.Now()
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = time.Now })
	up := fleet.IfaceSnap{Name: "ether1", Comment: "WAN1", Uplink: true}
	online := func(i ...fleet.IfaceSnap) fleet.Snapshot {
		return fleet.Snapshot{Status: "online", Interfaces: append([]fleet.IfaceSnap{}, i...)}
	}
	for _, c := range []struct {
		name string
		do   func(l *Limits, tg *fleet.Target) fleet.Snapshot
		want string
	}{
		{"still an uplink, down", func(*Limits, *fleet.Target) fleet.Snapshot { return online(up) }, ""},
		{"the ports not read", func(*Limits, *fleet.Target) fleet.Snapshot { return fleet.Snapshot{Status: "online"} }, ""},
		{"gone", func(*Limits, *fleet.Target) fleet.Snapshot { return online() }, "the interface is gone"},
		{"no uplink", func(*Limits, *fleet.Target) fleet.Snapshot { return online(fleet.IfaceSnap{Name: "ether1"}) }, "the interface is no uplink any more"},
		{"switched off", func(*Limits, *fleet.Target) fleet.Snapshot {
			return online(fleet.IfaceSnap{Name: "ether1", Uplink: true, Disabled: true})
		}, "the interface was switched off on the router"},
		{"no targets", func(l *Limits, _ *fleet.Target) fleet.Snapshot { l.Links = false; return online(up) }, "the uplinks are not pinged any more"},
		{"the limit is off", func(l *Limits, _ *fleet.Target) fleet.Snapshot { l.Values = nil; return online(up) }, "the threshold was switched off"},
		{"SNMP now", func(_ *Limits, tg *fleet.Target) fleet.Snapshot { tg.Method = "snmp"; return online(up) }, "the uplinks are not pinged any more"},
		{"not measured", func(*Limits, *fleet.Target) fleet.Snapshot { clock = clock.Add(61 * time.Minute); return online(up) }, "not measured for an hour"},
	} {
		var got events
		tg := tg
		limits := Limits{Values: map[string]int{"uplink-loss": 10}, Samples: 1, Links: true}
		w := &Watcher{Store: st, Pub: &got, Limits: func() Limits { return limits }}
		w.ObserveLinks(ctx, tg, map[string]fleet.LinkProbe{"ether1": linkSample(10, 5, 20, 1)})
		if c.want == "" && got.summary() == "" { // open since the case before
			got = events{{"metric": "uplink-loss:ether1", "state": "exceeded"}}
		}
		if got.summary() != "uplink-loss:ether1:exceeded" {
			if a, _ := st.Alerts(ctx); len(a) != 1 {
				t.Fatalf("%s: %v", c.name, got)
			}
		}
		got = nil
		w.Observe(ctx, tg, c.do(&limits, &tg))
		if c.want == "" && len(got) != 0 || c.want != "" && (len(got) != 1 || got[0]["reason"] != c.want || got[0]["interface"] != "ether1") {
			t.Errorf("%s: %v, want %q", c.name, got, c.want)
		}
		if a, _ := st.Alerts(ctx); (len(a) == 0) != (c.want != "") {
			t.Errorf("%s: stored %+v", c.name, a)
		}
	}
}
