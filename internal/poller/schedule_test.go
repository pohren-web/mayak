package poller

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// fakeStore serves a mutable target list and counts recorded polls.
type fakeStore struct {
	mu       sync.Mutex
	targets  []fleet.Target
	recorded map[int64]int
	stale    []fleet.Transition
}

func (f *fakeStore) setTargets(ts ...fleet.Target) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.targets = ts
}

func (f *fakeStore) PollTargets(context.Context) ([]fleet.Target, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fleet.Target(nil), f.targets...), nil
}

func (f *fakeStore) RecordSecond(context.Context, fleet.Target, fleet.SecondCheck) (bool, error) {
	return true, nil
}

func (f *fakeStore) RecordPoll(_ context.Context, t fleet.Target, _ fleet.Snapshot) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.recorded == nil {
		f.recorded = map[int64]int{}
	}
	f.recorded[t.ID]++
	return true, nil
}

func (f *fakeStore) MarkStale(context.Context, time.Duration) ([]fleet.Transition, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.stale
	f.stale = nil
	return out, nil
}

func (f *fakeStore) PruneMetrics(context.Context, int) error { return nil }
func (f *fakeStore) RollupMetrics(context.Context) error     { return nil }

// clockProvider records when each device was probed; a device in hang blocks
// until its probe times out.
type clockProvider struct {
	mu    sync.Mutex
	start time.Time
	at    map[int64][]time.Duration
	hang  map[int64]bool
}

func (c *clockProvider) Probe(ctx context.Context, t fleet.Target) fleet.Snapshot {
	c.mu.Lock()
	if c.at == nil {
		c.at = map[int64][]time.Duration{}
	}
	c.at[t.ID] = append(c.at[t.ID], time.Since(c.start))
	hang := c.hang[t.ID]
	c.mu.Unlock()
	if hang {
		<-ctx.Done()
		return fleet.Snapshot{Status: "offline", Error: "timeout"}
	}
	return fleet.Snapshot{Status: "online"}
}

func (c *clockProvider) probes(id int64) []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.at[id]...)
}

type events struct {
	mu  sync.Mutex
	got []map[string]any
}

func (e *events) Publish(ev Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.got = append(e.got, ev.Payload)
}

// run starts the poller and returns a function that stops it and waits.
func run(t *testing.T, p *Poller) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.Run(ctx) }()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cancel()
			<-done
		}
	}
	t.Cleanup(stop)
	return stop
}

func target(id int64, every time.Duration) fleet.Target {
	return fleet.Target{ID: id, Host: "10.0.0.1", Status: "unknown", PollInterval: every}
}

// REVIEW BUG-3: poll_interval_ms is honoured per device.
func TestEachDeviceKeepsItsOwnInterval(t *testing.T) {
	st := &fakeStore{}
	st.setTargets(target(1, 40*time.Millisecond), target(2, 400*time.Millisecond))
	prov := &clockProvider{start: time.Now()}
	stop := run(t, &Poller{Store: st, Provider: prov, Interval: 40 * time.Millisecond, Concurrency: 4})
	time.Sleep(1200 * time.Millisecond)
	stop()
	fast, slow := len(prov.probes(1)), len(prov.probes(2))
	if fast < 12 {
		t.Errorf("fast device (40 ms) polled %d times in 1.2 s", fast)
	}
	if slow < 2 || slow > 4 {
		t.Errorf("slow device (400 ms) polled %d times in 1.2 s, want 2..4", slow)
	}
	if fast < 4*slow {
		t.Errorf("fast %d vs slow %d: the per-device interval is not applied", fast, slow)
	}
}

// After a start the first polls are spread over one interval, not a burst.
func TestFirstPollsAreSpreadOverOneInterval(t *testing.T) {
	st := &fakeStore{}
	var ts []fleet.Target
	for i := int64(1); i <= 40; i++ {
		ts = append(ts, target(i, 0))
	}
	st.setTargets(ts...)
	prov := &clockProvider{start: time.Now()}
	stop := run(t, &Poller{Store: st, Provider: prov, Interval: 400 * time.Millisecond, Concurrency: 40})
	time.Sleep(600 * time.Millisecond)
	stop()
	early, latest := 0, time.Duration(0)
	for i := int64(1); i <= 40; i++ {
		p := prov.probes(i)
		if len(p) == 0 {
			t.Fatalf("device %d not polled within 1.5 intervals", i)
		}
		if p[0] < 100*time.Millisecond {
			early++
		}
		latest = max(latest, p[0])
	}
	if early > 20 || latest < 200*time.Millisecond {
		t.Errorf("first polls not spread: %d of 40 in the first 100 ms, last at %v", early, latest)
	}
}

// A device that hangs occupies one worker and delays nobody else, and is not
// probed twice at once.
func TestSlowDeviceDelaysOnlyItself(t *testing.T) {
	st := &fakeStore{}
	st.setTargets(target(1, 40*time.Millisecond), target(2, 40*time.Millisecond))
	prov := &clockProvider{start: time.Now(), hang: map[int64]bool{1: true}}
	stop := run(t, &Poller{Store: st, Provider: prov, Interval: 40 * time.Millisecond, Concurrency: 2, ProbeTimeout: 5 * time.Second})
	time.Sleep(600 * time.Millisecond)
	hung, healthy := len(prov.probes(1)), len(prov.probes(2))
	stop()
	if hung != 1 {
		t.Errorf("hung device probed %d times while its probe was in flight, want 1", hung)
	}
	if healthy < 6 {
		t.Errorf("healthy device polled %d times in 600 ms next to a hung one", healthy)
	}
}

// A device added while running is polled at once; a removed one no more.
func TestAddedDeviceIsPolledAtOnceRemovedOneNoMore(t *testing.T) {
	st := &fakeStore{}
	st.setTargets(target(1, 40*time.Millisecond))
	prov := &clockProvider{start: time.Now()}
	// the global interval sets the scheduler's resolution: 400 ms -> a 100 ms tick
	stop := run(t, &Poller{Store: st, Provider: prov, Interval: 400 * time.Millisecond, Concurrency: 4})
	time.Sleep(200 * time.Millisecond)
	added := time.Since(prov.start)
	st.setTargets(target(2, time.Minute))
	time.Sleep(300 * time.Millisecond)
	stop()
	p := prov.probes(2)
	if len(p) != 1 || p[0]-added > 200*time.Millisecond {
		t.Errorf("added device probed at %v (added at %v), want once, at once", p, added)
	}
	n := len(prov.probes(1))
	for _, at := range prov.probes(1) {
		if at > added+200*time.Millisecond {
			t.Errorf("removed device still polled at %v (removed at %v, %d probes)", at, added, n)
		}
	}
}

// REVIEW BUG-4: devices the store marks stale are announced live.
func TestStaleDevicesArePublished(t *testing.T) {
	site := int64(7)
	st := &fakeStore{stale: []fleet.Transition{{ID: 3, SiteID: &site, From: "online"}}}
	pub := &events{}
	stop := run(t, &Poller{Store: st, Provider: &clockProvider{start: time.Now()}, Pub: pub, Interval: time.Minute,
		Concurrency: 1, StaleCheck: 20 * time.Millisecond})
	time.Sleep(150 * time.Millisecond)
	stop()
	pub.mu.Lock()
	defer pub.mu.Unlock()
	for _, ev := range pub.got {
		if ev["type"] == "device-transition" && ev["deviceId"] == int64(3) && ev["from"] == "online" && ev["to"] == "stale" {
			return
		}
	}
	t.Fatalf("no stale transition published: %v", pub.got)
}

// The Settings page changes concurrency while probes run.
func TestLimiterResize(t *testing.T) {
	l := newLimiter(2)
	ctx := context.Background()
	short := func() context.Context {
		c, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		t.Cleanup(cancel)
		return c
	}
	if !l.acquire(ctx) || !l.acquire(ctx) {
		t.Fatal("two slots expected")
	}
	if l.acquire(short()) {
		t.Fatal("a third probe ran with a limit of 2")
	}
	l.setLimit(3)
	if !l.acquire(short()) {
		t.Fatal("raising the limit did not free a slot")
	}
	l.setLimit(1) // 3 in use: two must disappear as they come back
	l.release()
	l.release()
	if l.acquire(short()) {
		t.Fatal("shrinking did not take effect")
	}
	l.release()
	if !l.acquire(short()) || l.acquire(short()) {
		t.Fatal("after shrinking to 1 exactly one slot must remain")
	}
}

// A shorter interval applies at once: the device does not wait out the old one.
func TestShorterIntervalAppliesAtOnce(t *testing.T) {
	st := &fakeStore{}
	prov := &clockProvider{start: time.Now()}
	var interval atomic.Int64
	interval.Store(int64(10 * time.Minute))
	p := &Poller{Store: st, Provider: prov, Interval: 10 * time.Minute, Concurrency: 2,
		Tuning: func() (time.Duration, int, int) { return time.Duration(interval.Load()), 2, 90 }}
	stop := run(t, p)
	time.Sleep(100 * time.Millisecond) // after the first round: a device added later is polled at once
	st.setTargets(target(1, 0))
	time.Sleep(1300 * time.Millisecond)
	if n := len(prov.probes(1)); n != 1 {
		t.Fatalf("%d probes before the change, want 1", n)
	}
	interval.Store(int64(100 * time.Millisecond))
	time.Sleep(1500 * time.Millisecond)
	stop()
	if n := len(prov.probes(1)); n < 4 {
		t.Fatalf("%d probes in 1.5 s after the interval became 100 ms", n)
	}
}

// Device page: rates from two polls' counters; roles and neighbours kept
// between the slow reads.
func TestExtrasRatesAndRoles(t *testing.T) {
	x := &extras{}
	t0 := time.Unix(1000, 0)
	ifs := []fleet.IfaceSnap{{Name: "ether1"}, {Name: "ether2"}}
	x.rates(ifs, map[string][2]uint64{"ether1": {1000, 2000}, "ether2": {500, 500}}, t0)
	if ifs[0].RxBps != nil {
		t.Fatal("a rate from a single sample")
	}
	ifs = []fleet.IfaceSnap{{Name: "ether1"}, {Name: "ether2"}}
	x.rates(ifs, map[string][2]uint64{"ether1": {1000 + 125000, 2000 + 250000}, "ether2": {100, 900}}, t0.Add(10*time.Second))
	if *ifs[0].RxBps != 100000 || *ifs[0].TxBps != 200000 {
		t.Fatalf("rates %v %v, want 100 kbps / 200 kbps", *ifs[0].RxBps, *ifs[0].TxBps)
	}
	if ifs[1].RxBps != nil {
		t.Fatal("a counter that went back (reboot) gave a rate")
	}
	if !x.slowDue(t0) {
		t.Fatal("nothing read yet, but not due")
	}
	x.slow(t0, []routeros.Record{{"vlan-ids": "10", "tagged": "ether1", "untagged": "ether2"}},
		[]routeros.Neighbor{{Interface: "ether1", Identity: "core"}}, true)
	if x.slowDue(t0.Add(time.Minute)) || !x.slowDue(t0.Add(6*time.Minute)) {
		t.Fatal("slow reads not every 5 minutes")
	}
	ifs = []fleet.IfaceSnap{{Name: "ether1"}, {Name: "ether2"}}
	x.apply(ifs)
	if ifs[0].Lists != nil {
		t.Fatal("lists never read, but given")
	}
	x.members([]routeros.Record{{"list": "WAN", "interface": "ether1"}, {"list": "LAN", "interface": "ether1"},
		{"list": "WAN", "interface": "ether2", "disabled": "true"}})
	x.members(nil) // not read this time: the last read stays
	x.apply(ifs)
	if !slices.Equal(ifs[0].Lists, []string{"WAN", "LAN"}) || ifs[1].Lists == nil || len(ifs[1].Lists) != 0 {
		t.Fatalf("lists %+v", ifs)
	}
	if ifs[0].VlanRole != "trunk" || ifs[0].Neighbor != "core" || ifs[1].VlanRole != "access" || ifs[1].VlanIDs[0] != 10 {
		t.Fatalf("applied %+v", ifs)
	}
}
