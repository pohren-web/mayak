package notify

// LTE data plans (SPEC M4.8): the webhooks that take "lte.limit" are told
// once a month when a device's LTE use this month reaches the warning share
// of its limit, and once more when it reaches the limit. The month is the
// server's local calendar month; a stage that was passed while Mayak was
// down is told on the next look.

import (
	"context"
	"log/slog"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/guard"
)

// LTEWatch looks every `every` (default 10 minutes) until ctx ends.
func (s *Service) LTEWatch(ctx context.Context, every time.Duration) {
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
			if err := guard.Err("LTE limits", func() error { return s.lteCheck(ctx, time.Now()) }); err != nil && ctx.Err() == nil {
				slog.Warn("LTE limits", "err", err)
			}
		}
	}
}

func (s *Service) lteCheck(ctx context.Context, now time.Time) error {
	from := fleet.MonthStart(now)
	month := from.Format("2006-01")
	if err := s.Store.PruneLTEWarnings(ctx, month); err != nil {
		return err
	}
	plans, err := s.Store.LTEPlans(ctx)
	if err != nil {
		return err
	}
	for _, p := range plans {
		rx, tx, err := s.Store.LTEUsed(ctx, p.DeviceID, p.Ifaces, from)
		if err != nil {
			return err
		}
		used := rx + tx
		limit := int64(p.LimitMB) * 1_000_000
		stage := ""
		switch {
		case used >= limit:
			stage = "limit"
		case used*100 >= limit*int64(p.WarnPct):
			stage = "warning"
		default:
			continue
		}
		fresh, err := s.Store.LTEWarned(ctx, p.DeviceID, month, stage, now)
		if err != nil {
			return err
		}
		if stage == "limit" { // reaching the limit at once also counts as warned
			if _, err := s.Store.LTEWarned(ctx, p.DeviceID, month, "warning", now); err != nil {
				return err
			}
		}
		if fresh {
			s.Emit(Event{Type: "lte.limit", DeviceID: p.DeviceID, Data: map[string]any{
				"stage": stage, "month": month, "usedMb": used / 1_000_000, "limitMb": p.LimitMB,
				"percent": used * 100 / limit, "rxBytes": rx, "txBytes": tx}})
		}
	}
	return nil
}
