package notify

// A router that stopped sending its log (queue 163; the dashboard and the
// morning summary show it since queue 61): the webhooks that take
// "log.silent" are told once a silence, and "log.heard" when the log comes
// again. An acknowledged silence is not told, nor its end.

import (
	"context"
	"log/slog"
	"time"

	"mayak/internal/auth"
	"mayak/internal/guard"
)

// LogSilenceWatch looks every `every` (default 10 minutes) until ctx ends.
func (s *Service) LogSilenceWatch(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = 10 * time.Minute
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := guard.Err("silent logs", func() error { return s.silenceCheck(ctx) }); err != nil && ctx.Err() == nil {
				slog.Warn("silent logs", "err", err)
			}
		}
	}
}

func (s *Service) silenceCheck(ctx context.Context) error {
	all := &auth.User{Role: "superadmin"}
	back, err := s.Store.LogsHeardAgain(ctx)
	if err != nil {
		return err
	}
	for _, b := range back {
		s.Emit(Event{Type: "log.heard", DeviceID: b.DeviceID, Data: map[string]any{"since": time.UnixMilli(b.Since).UTC().Format("2006-01-02 15:04")}})
	}
	silent, err := s.Store.SilentLogs(ctx, all, s.LogSilence)
	if err != nil || len(silent) == 0 {
		return err
	}
	acks, err := s.Store.AckSetOf(ctx, nil)
	if err != nil {
		return err
	}
	for _, x := range silent {
		if acks.Has("log-silent", x.DeviceID, x.AckRef) {
			continue
		}
		fresh, err := s.Store.LogSilenceTold(ctx, x.DeviceID, *x.LastAt)
		if err != nil {
			return err
		}
		if fresh {
			s.Emit(Event{Type: "log.silent", DeviceID: x.DeviceID, Data: map[string]any{
				"since": time.UnixMilli(*x.LastAt).UTC().Format("2006-01-02 15:04"), "hours": int(time.Since(time.UnixMilli(*x.LastAt)).Hours())}})
		}
	}
	return nil
}
