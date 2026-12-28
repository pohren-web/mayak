package poller

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

func TestLinkChanges(t *testing.T) {
	tg := "8.8.8.8"
	p := func(s string) fleet.LinkProbe { return fleet.LinkProbe{State: s, Target: &tg} }
	before := map[string]fleet.LinkProbe{"ether1": p("answers"), "ether2": p("silent"), "lte1": p("unknown"), "sfp1": p("answers")}
	now := map[string]fleet.LinkProbe{"ether1": p("silent"), "ether2": p("answers"), "lte1": p("silent"), "sfp1": p("unknown"), "new1": p("silent")}
	got := map[string]string{}
	for _, c := range linkChanges(before, now, map[string]string{"ether1": "WAN1"}) {
		got[c.Interface] = c.State
		if c.Interface == "ether1" && (c.Comment != "WAN1" || c.Target != "8.8.8.8") {
			t.Errorf("%+v", c)
		}
	}
	want := map[string]string{"ether1": "silent", "ether2": "answers"} // unknown and a first probe: no change
	if len(got) != len(want) || got["ether1"] != "silent" || got["ether2"] != "answers" {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// Which target tells how well the link carries, and what it costs to find out.
func TestAskTargets(t *testing.T) {
	a, b, c := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	names := map[netip.Addr]string{a: "a", b: "b", c: "c"}
	for _, x := range []struct {
		name      string
		wasSilent bool
		lost      map[string]int // "a10": of the 10 quick requests to a, "a3": of the 3 slow ones; -1: an error; not named: none
		asked     string
		want      string // state target received/sent
	}{
		{"the first answers", false, nil, "a10", "answers a 10/10"},
		{"one lost is nothing yet", false, map[string]int{"a10": 1}, "a10", "answers a 9/10"},
		{"the target's fault", false, map[string]int{"a10": 3}, "a10 b10", "answers b 10/10"},
		{"the link's fault", false, map[string]int{"a10": 3, "b10": 1}, "a10 b10", "answers a 7/10"},
		{"nobody else to ask", false, map[string]int{"a10": 3, "b10": -1}, "a10 b10", "answers a 7/10"},
		{"the first is dead", false, map[string]int{"a10": 10, "a3": 3, "b10": 4}, "a10 a3 b10 c10", "answers c 10/10"},
		{"slower than half a second", false, map[string]int{"a10": 10}, "a10 a3", "answers a 3/3"},
		{"silent", false, map[string]int{"a10": 10, "a3": 3, "b10": 10, "b3": 3, "c10": 10, "c3": 3}, "a10 a3 b10 b3 c10 c3", "silent c 0/3"},
		{"silent still", true, map[string]int{"a3": 3, "b3": 3, "c3": 3}, "a3 b3 c3", "silent c 0/3"},
		{"back", true, nil, "a3 a10", "answers a 10/10"},
		{"back, and slow", true, map[string]int{"a10": 10}, "a3 a10", "answers a 3/3"},
		{"cannot ping", false, map[string]int{"a10": -1}, "a10", "unknown"},
	} {
		var asked []string
		p := askTargets([]netip.Addr{a, b, c}, x.wasSilent, func(to netip.Addr, count int, every time.Duration) (routeros.PingResult, error) {
			if want := map[int]time.Duration{10: 500 * time.Millisecond, 3: time.Second}[count]; every != want {
				t.Errorf("%s: %d requests %v apart", x.name, count, every)
			}
			k := fmt.Sprintf("%s%d", names[to], count)
			asked = append(asked, k)
			lost := x.lost[k]
			if lost < 0 {
				return routeros.PingResult{}, errors.New("no")
			}
			return routeros.PingResult{Sent: count, Received: count - lost, Avg: 5 * time.Millisecond}, nil
		})
		got := p.State
		if p.Target != nil {
			got += fmt.Sprintf(" %s %d/%d", names[netip.MustParseAddr(*p.Target)], *p.Received, *p.Sent)
		}
		if got != x.want || strings.Join(asked, " ") != x.asked {
			t.Errorf("%s: %q asked %v, want %q asked %s", x.name, got, asked, x.want, x.asked)
		}
	}
}

func TestLinkProbeDelays(t *testing.T) {
	p := linkProbe(netip.MustParseAddr("192.0.2.1"), routeros.PingResult{Sent: 4, Received: 3, Min: 10 * time.Millisecond, Avg: 12 * time.Millisecond, Max: 15 * time.Millisecond,
		RTT: []time.Duration{10 * time.Millisecond, 11500 * time.Microsecond, routeros.NoReply, 15 * time.Millisecond}})
	if p.State != "answers" || *p.RTT != 12 || *p.RTTMin != 10 || *p.RTTMax != 15 || *p.Jitter != 1.5 || p.Pairs != 1 {
		t.Errorf("%+v", p)
	}
	if p = linkProbe(netip.MustParseAddr("192.0.2.1"), routeros.PingResult{Sent: 3, Received: 2}); p.RTT != nil || p.Jitter != nil {
		t.Errorf("delays nobody told: %+v", p)
	}
}

// slowPinger: every ping of device 1 takes until released.
type slowPinger struct {
	linkRouter
	release chan struct{}
	started chan struct{}
}

type linkRouter struct{}

func (linkRouter) Probe(_ context.Context, t fleet.Target) fleet.Snapshot {
	return fleet.Snapshot{Status: "online", Interfaces: []fleet.IfaceSnap{{Name: "ether1", Comment: "WAN1", Running: true}, {Name: "ether2", Comment: "WAN2"}, {Name: "ether3", Running: true}}}
}

func (s slowPinger) PingOut(ctx context.Context, t fleet.Target, iface string, _ netip.Addr, count int, _ time.Duration) (routeros.PingResult, error) {
	if t.ID == 1 {
		s.started <- struct{}{}
		select {
		case <-s.release:
		case <-ctx.Done():
			return routeros.PingResult{}, ctx.Err()
		}
	}
	return routeros.PingResult{Sent: count, Received: count}, nil
}

type linkStore struct {
	snapStore
	lmu  sync.Mutex
	seen []string
}

func (s *linkStore) RecordLinkProbe(_ context.Context, id int64, iface string, p fleet.LinkProbe, _ time.Time) error {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	s.seen = append(s.seen, fmt.Sprintf("%d %s %s", id, iface, p.State))
	return nil
}

// The pings of one router take seconds: the others are polled meanwhile,
// even with a single slot; that router itself only after them (one
// connection). Only running uplinks are pinged.
func TestLinkProbesOutsideTheSlot(t *testing.T) {
	st := &linkStore{}
	st.setTargets(fleet.Target{ID: 1, Name: "a", Host: "198.18.0.1", Method: "ssh"}, fleet.Target{ID: 2, Name: "b", Host: "198.18.0.2", Method: "ssh"})
	prov := slowPinger{release: make(chan struct{}), started: make(chan struct{}, 9)}
	var mu sync.Mutex
	watched := map[int64][]string{}
	p := &Poller{Store: st, Provider: prov, Interval: 20 * time.Millisecond, Concurrency: 1,
		LinkTargets: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.0.2.1")} },
		WatchLinks: func(_ context.Context, t fleet.Target, probes map[string]fleet.LinkProbe) {
			mu.Lock()
			defer mu.Unlock()
			for name, x := range probes {
				watched[t.ID] = append(watched[t.ID], name+" "+x.Comment+" "+x.State)
			}
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.Run(ctx) }()
	<-prov.started
	until(t, "device 2 polled while device 1 pings", func() bool { _, n := st.get(2); return n >= 3 })
	if _, n := st.get(1); n != 1 {
		t.Errorf("device 1 polled %d times during its pings", n)
	}
	close(prov.release)
	until(t, "device 1 polled again", func() bool { _, n := st.get(1); return n >= 3 })
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(watched) != "map[1:[ether1 WAN1 answers] 2:[ether1 WAN1 answers]]" { // once in five minutes
		t.Errorf("watched %v", watched)
	}
	st.lmu.Lock()
	defer st.lmu.Unlock()
	if len(st.seen) != 2 {
		t.Errorf("stored %v", st.seen)
	}
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("not in time: %s", what)
}

// deadPinger: nobody answers out of the interfaces named, and every such ping
// takes a while.
type deadPinger struct {
	linkRouter
	dead  map[string]bool
	asked *[]string
}

func (d deadPinger) PingOut(ctx context.Context, _ fleet.Target, iface string, _ netip.Addr, count int, _ time.Duration) (routeros.PingResult, error) {
	*d.asked = append(*d.asked, iface)
	if !d.dead[iface] {
		return routeros.PingResult{Sent: count, Received: count}, nil
	}
	select {
	case <-time.After(80 * time.Millisecond):
		return routeros.PingResult{Sent: count}, nil
	case <-ctx.Done():
		return routeros.PingResult{}, ctx.Err()
	}
}

type linkEvents struct{ got []string }

func (e *linkEvents) Publish(ev Event) {
	e.got = append(e.got, fmt.Sprint(ev.Payload["interface"], " ", ev.Payload["state"]))
}

// Several uplinks silent at once take longer than the time of one round: the
// one it did not reach stays as it was, comes first the next time, and is
// told then.
func TestLinkProbesOutOfTime(t *testing.T) {
	old := linkBudget
	linkBudget = 200 * time.Millisecond // one silent uplink takes 160 ms, one silent already 80
	defer func() { linkBudget = old }()
	var asked []string
	st, pub, prov := &linkStore{}, &linkEvents{}, deadPinger{dead: map[string]bool{}, asked: &asked}
	var watched []map[string]fleet.LinkProbe
	p := &Poller{Store: st, Provider: prov, Pub: pub, LinkTargets: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.0.2.1")} },
		WatchLinks: func(_ context.Context, _ fleet.Target, probes map[string]fleet.LinkProbe) {
			watched = append(watched, probes)
		}}
	up := func(n string) fleet.IfaceSnap { return fleet.IfaceSnap{Name: n, Uplink: true, Running: true} }
	round := func() {
		asked = nil
		p.linkAt.Delete(int64(1))
		p.probeLinks(context.Background(), fleet.Target{ID: 1, Method: "ssh"}, fleet.Snapshot{Status: "online", Interfaces: []fleet.IfaceSnap{up("ether1"), up("ether2")}})
	}
	round()
	prov.dead["ether1"], prov.dead["ether2"] = true, true
	round()
	if fmt.Sprint(pub.got) != "[ether1 silent]" || watched[1]["ether2"].State != "unknown" {
		t.Fatalf("told %v, watched %v", pub.got, watched[1])
	}
	if len(st.seen) != 3 { // the third: ether1 of the second round
		t.Errorf("stored %v", st.seen)
	}
	round()
	if asked[0] != "ether2" || fmt.Sprint(pub.got) != "[ether1 silent ether2 silent]" {
		t.Errorf("asked %v, told %v", asked, pub.got)
	}
}
