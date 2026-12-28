package notify

// Heartbeat out (SPEC M16.4): a request every few minutes to the webhooks
// that take the "heartbeat" event, for a watchdog outside that raises the
// alarm when they stop. A site whose providers are all down, or a server
// that has stopped, cannot send its own alert — the silence is the alert.
// So a beat is sent only while Mayak does its job: while at least one
// enabled device was polled lately (or there is none to poll).

import (
	"context"
	"log/slog"
	"time"
)

// Heartbeat runs until ctx ends. every: the time between beats (a live
// setting); interval: the poll interval, for what "lately" means.
func (s *Service) Heartbeat(ctx context.Context, every, interval func() time.Duration) {
	last := time.Now()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	silent := false
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if now.Sub(last) < every() {
				continue
			}
			last = now
			window := 5 * interval() / 2 // as for "stale": 2.5 poll intervals, 90 s at least
			if window < 90*time.Second {
				window = 90 * time.Second
			}
			devices, polled, err := s.Store.PollFreshness(ctx, window)
			if err != nil {
				slog.Warn("heartbeat: the poll state was not read", "err", err)
				continue
			}
			if !alive(devices, polled) {
				if !silent {
					slog.Warn("heartbeat withheld: no enabled device was polled lately", "devices", devices, "window", window.String())
				}
				silent = true
				continue
			}
			silent = false
			s.Emit(Event{Type: "heartbeat", Data: map[string]any{"devices": devices, "polled": polled}})
		}
	}
}

// alive: nothing to poll, or something was polled.
func alive(devices, polled int) bool { return devices == 0 || polled > 0 }
