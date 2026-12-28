package poller

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"mayak/internal/fleet"
)

// hostProvider answers per address: "online", "offline" or "key-changed".
type hostProvider struct {
	mu    sync.Mutex
	state map[string]string
	asked []string
}

func (h *hostProvider) Probe(_ context.Context, t fleet.Target) fleet.Snapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked = append(h.asked, t.Host)
	switch st := h.state[t.Host]; st {
	case "online":
		return fleet.Snapshot{Status: "online"}
	case "key-changed":
		return fleet.Snapshot{Status: "key-changed", Error: "another key", Presented: &fleet.Identity{SSHHostKey: "other"}}
	default:
		return fleet.Snapshot{Status: "offline", Error: "timeout"}
	}
}

func (h *hostProvider) take() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := strings.Join(h.asked, " ")
	h.asked = nil
	return out
}

// secondStore remembers what RecordSecond and RecordPoll were given.
type secondStore struct {
	fakeStore
	checks []fleet.SecondCheck
	polled []string // host: status
}

func (s *secondStore) RecordSecond(_ context.Context, _ fleet.Target, c fleet.SecondCheck) (bool, error) {
	s.checks = append(s.checks, c)
	return true, nil
}

func (s *secondStore) RecordPoll(_ context.Context, t fleet.Target, snap fleet.Snapshot) (bool, error) {
	s.polled = append(s.polled, t.Host+":"+snap.Status)
	return true, nil
}

type payloads struct{ list []map[string]any }

func (p *payloads) Publish(ev Event) {
	if ev.Payload["type"] == "second-address" {
		p.list = append(p.list, ev.Payload)
	}
}

func (p *payloads) states() string {
	var s []string
	for _, x := range p.list {
		s = append(s, x["state"].(string))
	}
	p.list = nil
	return strings.Join(s, " ")
}

func TestSecondAddress(t *testing.T) {
	ctx := context.Background()
	prov := &hostProvider{state: map[string]string{"10.0.0.1": "online", "10.9.0.1": "online"}}
	st := &secondStore{}
	pub := &payloads{}
	p := &Poller{Store: st, Provider: prov, Pub: pub, ProbeTimeout: time.Second, Live: true}
	tg := fleet.Target{ID: 1, Name: "gw", Host: "10.0.0.1", Method: "ssh", SSHHostKey: "SHA256:k", Status: "online"}
	tg.First, tg.Second = "10.0.0.1", "10.9.0.1"

	// on the first, answering: the second checked once it is due
	p.pollOne(ctx, tg)
	if got := prov.take(); got != "10.0.0.1 10.9.0.1" {
		t.Fatalf("due check: %q", got)
	}
	ok := true
	tg.SecondOK, tg.SecondChecked = &ok, time.Now()
	p.pollOne(ctx, tg)
	if got := prov.take(); got != "10.0.0.1" {
		t.Fatalf("checked lately: %q", got)
	}

	// the first stops answering: the second at once, polled there
	prov.state["10.0.0.1"] = "offline"
	st.polled = nil
	p.pollOne(ctx, tg)
	if got := prov.take(); got != "10.0.0.1 10.9.0.1" {
		t.Fatalf("switch: %q", got)
	}
	if st.polled[0] != "10.9.0.1:online" || !st.checks[len(st.checks)-1].Active || pub.states() != "second" {
		t.Fatalf("switch not recorded: %v %+v", st.polled, st.checks)
	}

	// on the second: the first tried again (due at once after a start), then not for a while
	on2 := tg.At(tg.Second)
	p.pollOne(ctx, on2)
	if got := prov.take(); got != "10.9.0.1 10.0.0.1" {
		t.Fatalf("way back tried: %q", got)
	}
	p.pollOne(ctx, on2)
	if got := prov.take(); got != "10.9.0.1" {
		t.Fatalf("not again so soon: %q", got)
	}

	// the second presents another key: not polled there, nothing stored as the identity
	prov.state["10.9.0.1"] = "key-changed"
	st.polled = nil
	p.pollOne(ctx, on2)
	if got := st.polled[len(st.polled)-1]; got != "10.9.0.1:offline" {
		t.Fatalf("a foreign key at the second: %q", got)
	}
	if pub.states() != "down" {
		t.Fatal("the second going down is told")
	}
	prov.take()

	// the first answers again: back
	prov.state["10.0.0.1"] = "online"
	prov.state["10.9.0.1"] = "online"
	st.polled = nil
	bad := false
	on2.SecondOK = &bad
	p.pollOne(ctx, on2)
	if got := prov.take(); got != "10.9.0.1" {
		t.Fatalf("the first not tried before it is due: %q", got)
	}
	pub.states()
	st.polled = nil
	p.seconds.back[on2.ID] = time.Time{} // secondEvery later
	p.pollOne(ctx, on2)
	if st.polled[0] != "10.0.0.1:online" || st.checks[len(st.checks)-1].Active || pub.states() != "up first" {
		t.Fatalf("back to the first: %v %+v", st.polled, st.checks[len(st.checks)-1])
	}
}

// Live: no second address without a pinned identity, never trusted on first use there.
func TestSecondAddressNeedsAPin(t *testing.T) {
	ctx := context.Background()
	prov := &hostProvider{state: map[string]string{"10.0.0.1": "offline", "10.9.0.1": "online"}}
	st := &secondStore{}
	p := &Poller{Store: st, Provider: prov, ProbeTimeout: time.Second, Live: true}
	tg := fleet.Target{ID: 2, Name: "new", Host: "10.0.0.1", Method: "ssh", First: "10.0.0.1", Second: "10.9.0.1"}
	p.pollOne(ctx, tg)
	if got := prov.take(); got != "10.0.0.1" {
		t.Fatalf("second asked without a pin: %q", got)
	}
	if len(st.checks) != 0 {
		t.Fatalf("not checked, so no alert either: %+v", st.checks)
	}
	rest := tg
	rest.Method, rest.SSHHostKey = "rest", "SHA256:ssh-only"
	p.pollOne(ctx, rest)
	if got := prov.take(); got != "10.0.0.1" {
		t.Fatalf("REST needs the certificate pinned: %q", got)
	}
	// whoever asks: the live provider refuses an unpinned second address
	if !unpinnedSecond(tg.At(tg.Second)) || unpinnedSecond(tg) {
		t.Fatal("unpinnedSecond")
	}
	if why := refusal(tg.At(tg.Second), true); !strings.Contains(why, "not pinned") {
		t.Fatalf("commands: %q", why)
	}
}

// A demo device stays one at either address (live-safety, SEC-16).
func TestDemoAtEitherAddress(t *testing.T) {
	tg := fleet.Target{Host: "10.0.0.1", First: "10.0.0.1", Second: "192.0.2.7"}
	if !IsDemo(tg) || !IsDemo(tg.At(tg.Second)) {
		t.Fatal("a documentation address as the second address is a demo device")
	}
}
