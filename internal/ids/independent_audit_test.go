package ids

// The findings of the independent audit of the router writes
// (the review of 2026-12-22): each test failed on 0.7.50.

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// gateExec holds the first write until the gate opens.
type gateExec struct {
	mu    sync.Mutex
	runs  []string
	begun chan struct{}
	gate  chan struct{}
	once  sync.Once
	err   error // the answer of the first one
}

func (g *gateExec) Exec(_ context.Context, t fleet.Target, _ poller.Cred, script string) (string, error) {
	kind := "block"
	if strings.Contains(script, " remove ") {
		kind = "release"
	}
	g.mu.Lock()
	g.runs = append(g.runs, kind+" "+t.Name)
	first := len(g.runs) == 1
	g.mu.Unlock()
	if first {
		close(g.begun)
		<-g.gate
		return "", g.err
	}
	return "", nil
}

func (g *gateExec) list() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string{}, g.runs...)
}

func (g *gateExec) has(s string) bool {
	for _, r := range g.list() {
		if r == s {
			return true
		}
	}
	return false
}

func indepBlock(t *testing.T, during func(s *Service, st *fleet.Store, mode *string), first error) (*Service, *fleet.Store, *gateExec) {
	t.Helper()
	ctx := context.Background()
	g := &gateExec{begun: make(chan struct{}), gate: make(chan struct{}), err: first}
	s, st, _, mode, _ := autoService(t, 20, func(s *Service) {
		s.Blocker.Exec = g
		s.RetryEvery, s.Blocker.Rest = 50*time.Millisecond, 50*time.Millisecond
	})
	a := device(t, st, "gw-a", "198.18.0.1", "mayak-ro")
	b := device(t, st, "gw-b", "198.18.0.2", "mayak-ro")
	optIn(t, st, a, b)
	for i := 0; i < 3; i++ {
		s.Observe(ctx, a, time.Now(), "login failure for user admin from 203.0.113.9 via ssh")
	}
	select {
	case <-g.begun:
	case <-time.After(5 * time.Second):
		t.Fatal("no block began")
	}
	during(s, st, mode)
	close(g.gate)
	time.Sleep(700 * time.Millisecond) // the rest of the run, and a dozen retries
	return s, st, g
}

// The admin sees his own address being blocked and whitelists it while the
// block is still going from router to router.
func TestAuditWhitelistDuringABlock(t *testing.T) {
	ctx := context.Background()
	s, st, g := indepBlock(t, func(s *Service, st *fleet.Store, _ *string) {
		if _, err := st.AddWhitelist(ctx, "203.0.113.9/32", "it is me"); err != nil {
			t.Fatal(err)
		}
		s.Reload(ctx) // what the API does after the change
	}, nil)
	t.Logf("writes: %v", g.list())
	if g.has("block gw-b") {
		t.Error("gw-b got the block of an address that was on the whitelist already")
	}
	if !g.has("release gw-a") {
		t.Error("gw-a keeps the block of a whitelisted address: no release was sent")
	}
	pending, _ := st.PendingReleaseDevices(ctx)
	rows, _ := st.BlockRows(ctx)
	off, _ := st.Offenders(ctx, time.Now().UnixMilli())
	t.Logf("pending releases: %v; rows: %+v; offenders listed: %d", pending, rows["203.0.113.9"], len(off))
	_ = s
}

// The same when the only answer was a broken connection ("lost": the entry
// may well be on the router) and the address is whitelisted after the run.
func TestAuditWhitelistAfterALostBlock(t *testing.T) {
	ctx := context.Background()
	g := &gateExec{begun: make(chan struct{}), gate: make(chan struct{}), err: poller.ErrLost}
	close(g.gate)
	s, st, _, _, _ := autoService(t, 20, func(s *Service) {
		s.Blocker.Exec = g
		s.RetryEvery, s.Blocker.Rest = time.Hour, time.Hour
	})
	a := device(t, st, "gw-a", "198.18.0.1", "mayak-ro")
	optIn(t, st, a)
	for i := 0; i < 3; i++ {
		s.Observe(ctx, a, time.Now(), "login failure for user admin from 203.0.113.9 via ssh")
	}
	waitUntil(t, "the lost block", func() bool {
		rows, _ := st.BlockRows(ctx)
		return len(rows["203.0.113.9"]) == 1
	})
	st.AddWhitelist(ctx, "203.0.113.9/32", "it is me")
	s.Reload(ctx)
	time.Sleep(300 * time.Millisecond)
	if !g.has("release gw-a") {
		t.Errorf("the router may hold the block, and no release was sent: %v", g.list())
	}
}

// The admin switches the mode off (or to audit) while a block goes from
// router to router: the emergency brake of auto mode.
func TestAuditModeOffDuringABlock(t *testing.T) {
	_, _, g := indepBlock(t, func(s *Service, _ *fleet.Store, _ *string) {
		if err := s.Pause(); err != nil { // the mode is "audit" from here on
			t.Fatal(err)
		}
	}, nil)
	if g.has("block gw-b") {
		t.Errorf("gw-b was written to after the mode went back to audit: %v", g.list())
	}
}

// The server stops while a block is being written: the router may hold it,
// so the attempt must be kept (else nothing ever takes it off again).
func TestAuditStopDuringABlockKeepsItsResult(t *testing.T) {
	ctx := context.Background()
	g := &gateExec{begun: make(chan struct{}), gate: make(chan struct{}), err: poller.ErrLost}
	s, st, _, _, cancel := autoService(t, 20, func(s *Service) { s.Blocker.Exec = g })
	a := device(t, st, "gw-a", "198.18.0.1", "mayak-ro")
	optIn(t, st, a)
	for i := 0; i < 3; i++ {
		s.Observe(ctx, a, time.Now(), "login failure for user admin from 203.0.113.9 via ssh")
	}
	<-g.begun
	cancel() // the server stops; the write breaks off as "result unknown"
	close(g.gate)
	time.Sleep(400 * time.Millisecond)
	rows, err := st.BlockRows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows["203.0.113.9"]) == 0 {
		t.Error("the block was sent to gw-a, and no result of it is stored")
	}
}
