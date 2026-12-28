package poller

import (
	"context"
	"sync"
)

// limiter bounds the probes running at once; its size can change while
// probes run (the Settings page). Shrinking takes effect as probes finish.
type limiter struct {
	tokens chan struct{}
	mu     sync.Mutex
	limit  int
	debt   int // tokens to swallow on release after a shrink
}

const maxConcurrency = 1000 // the upper bound of MONITOR_CONCURRENCY

func newLimiter(n int) *limiter {
	l := &limiter{tokens: make(chan struct{}, maxConcurrency)}
	l.setLimit(n)
	return l
}

func (l *limiter) acquire(ctx context.Context) bool {
	select {
	case <-l.tokens:
		return true
	case <-ctx.Done():
		return false
	}
}

func (l *limiter) release() {
	l.mu.Lock()
	if l.debt > 0 {
		l.debt--
		l.mu.Unlock()
		return
	}
	l.mu.Unlock()
	l.tokens <- struct{}{}
}

func (l *limiter) setLimit(n int) {
	n = max(1, min(n, maxConcurrency))
	l.mu.Lock()
	defer l.mu.Unlock()
	diff := n - l.limit
	l.limit = n
	for ; diff > 0; diff-- {
		if l.debt > 0 {
			l.debt--
		} else {
			l.tokens <- struct{}{}
		}
	}
	for ; diff < 0; diff++ {
		select {
		case <-l.tokens: // a free token: gone at once
		default:
			l.debt++ // in use: gone when it comes back
		}
	}
}
