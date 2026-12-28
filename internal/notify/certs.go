package notify

// Certificates that end soon (SPEC M16.7): the webhooks that take
// "certificate.expiring" are told once when a router's certificate comes
// within the days set (Settings) of its end, and once more when it has ended.
// A renewed certificate (another end) is told again when its time comes; an
// acknowledged one is not told.

import (
	"context"
	"log/slog"
	"time"

	"mayak/internal/guard"
)

// CertWatch looks every `every` (default 10 minutes) until ctx ends; days:
// the warning time (a live setting).
func (s *Service) CertWatch(ctx context.Context, days func() int, every time.Duration) {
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
			if err := guard.Err("certificate warnings", func() error { return s.certCheck(ctx, days(), time.Now()) }); err != nil && ctx.Err() == nil {
				slog.Warn("certificate warnings", "err", err)
			}
		}
	}
}

func (s *Service) certCheck(ctx context.Context, days int, now time.Time) error {
	if err := s.Store.PruneCertWarnings(ctx); err != nil {
		return err
	}
	list, err := s.Store.CertsEnding(ctx, now.Add(time.Duration(days)*24*time.Hour), now)
	if err != nil || len(list) == 0 {
		return err
	}
	acks, err := s.Store.AckSetOf(ctx, nil)
	if err != nil {
		return err
	}
	for _, c := range list {
		if acks.Has("certificate", c.DeviceID, c.Name) {
			continue
		}
		stage := "soon"
		if c.DaysLeft < 0 {
			stage = "expired"
		}
		fresh, err := s.Store.CertWarned(ctx, c, stage, now)
		if err != nil {
			return err
		}
		if fresh {
			s.Emit(Event{Type: "certificate.expiring", DeviceID: c.DeviceID, Data: map[string]any{
				"name": c.Name, "commonName": c.CommonName, "expires": c.Expires, "daysLeft": c.DaysLeft, "expired": stage == "expired"}})
		}
	}
	return nil
}
