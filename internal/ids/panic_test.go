package ids

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/poller"
)

// brokenExec falls over while it writes to one router.
type brokenExec struct {
	fakeExec
	broken bool
}

func (b *brokenExec) Exec(ctx context.Context, t fleet.Target, as poller.Cred, script string) (string, error) {
	b.mu.Lock()
	broken := b.broken
	b.mu.Unlock()
	if broken {
		var lines []string
		return lines[len(script)], nil
	}
	return b.fakeExec.Exec(ctx, t, as, script)
}

func (b *brokenExec) set(v bool) { b.mu.Lock(); b.broken = v; b.mu.Unlock() }

// Audit D6: an error of the program in one write neither ends the queue of
// writes nor leaves the one who released an address waiting for ever.
func TestPanicInAWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ex := &brokenExec{}
	s, st, _, _, _ := autoService(t, 20, func(s *Service) { s.Blocker.Exec = ex })
	gw := device(t, st, "ok-gw", "198.18.0.1", "mayak-ro")
	optIn(t, st, gw)
	burst := func(ip string) {
		for i := 0; i < 3; i++ {
			s.Observe(ctx, gw, time.Now(), "login failure for user admin from "+ip+" via ssh")
		}
	}
	runs := func() int { ex.mu.Lock(); defer ex.mu.Unlock(); return len(ex.runs) }
	burst("203.0.113.9")
	waitUntil(t, "the first block", func() bool { return runs() == 1 })

	ex.set(true)
	released := make(chan struct{})
	go func() { defer close(released); s.Release(ctx, netip.MustParseAddr("203.0.113.9")) }()
	select {
	case <-released:
		if ctx.Err() != nil {
			t.Fatal("the release was answered only when its request ran out")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("the release was never answered")
	}
	ex.set(false)
	burst("203.0.113.10")
	waitUntil(t, "a block after it", func() bool { return runs() == 2 })
}
