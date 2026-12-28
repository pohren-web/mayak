package poller

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"mayak/internal/fleet"
)

// snapStore keeps the last result stored of each device.
type snapStore struct {
	fakeStore
	smu   sync.Mutex
	snaps map[int64]fleet.Snapshot
	polls map[int64]int
}

func (s *snapStore) RecordPoll(_ context.Context, t fleet.Target, snap fleet.Snapshot) (bool, error) {
	s.smu.Lock()
	defer s.smu.Unlock()
	if s.snaps == nil {
		s.snaps, s.polls = map[int64]fleet.Snapshot{}, map[int64]int{}
	}
	s.snaps[t.ID] = snap
	s.polls[t.ID]++
	return true, nil
}

func (s *snapStore) get(id int64) (fleet.Snapshot, int) {
	s.smu.Lock()
	defer s.smu.Unlock()
	return s.snaps[id], s.polls[id]
}

type brokenProvider struct{}

func (brokenProvider) Probe(_ context.Context, t fleet.Target) fleet.Snapshot {
	if t.ID == 2 {
		var list []string
		_ = list[len(t.Name)] // an answer Mayak did not expect
	}
	return fleet.Snapshot{Status: "online"}
}

// Audit D6: an error of the program on one router's answer is that router's
// result; the others are polled on, and so is it. It is not "offline" -
// nothing is known of it.
func TestPanicOnOneDevice(t *testing.T) {
	st := &snapStore{}
	st.setTargets(fleet.Target{ID: 1, Name: "a", Host: "198.18.0.1"}, fleet.Target{ID: 2, Name: "b", Host: "198.18.0.2"})
	watched := 0
	p := &Poller{Store: st, Provider: brokenProvider{}, Interval: 40 * time.Millisecond, Concurrency: 2,
		Watch: func(_ context.Context, t fleet.Target, _ fleet.Snapshot) {
			if t.ID == 1 {
				watched++
				panic("the thresholds fell over") // after the result is stored: it stays
			}
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, a := st.get(1)
		_, b := st.get(2)
		if a >= 3 && b >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("polls: %d of the good one, %d of the other", a, b)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	good, _ := st.get(1)
	bad, _ := st.get(2)
	if good.Status != "online" {
		t.Errorf("the good one: %+v", good)
	}
	if bad.Status != "not-accessible" || !strings.Contains(bad.Error, "an error of the program") {
		t.Errorf("the other: %q %q", bad.Status, bad.Error)
	}
	if watched == 0 {
		t.Error("the watch was not called")
	}
}
