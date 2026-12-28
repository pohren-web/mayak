package mapread

import (
	"context"
	"log/slog"
	"time"

	"mayak/internal/fleet"
)

// Cables has the network map remember its cables (queue 107): every so often
// it compares the map of now with what is known. It asks no router anything.
type Cables struct {
	Store *fleet.Store
	First time.Duration // before the first round: the polls go first
	Every time.Duration
}

func (c *Cables) Run(ctx context.Context) {
	wait := c.First
	failed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		start := time.Now()
		err := c.Store.RecordCables(ctx)
		if err != nil && ctx.Err() == nil && !failed {
			slog.Error("network map: cables not recorded", "err", err)
		}
		failed = err != nil
		wait = max(c.Every, 20*time.Since(start)) // a large fleet: at most a twentieth of the time
	}
}
