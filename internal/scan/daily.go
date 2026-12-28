package scan

// The scan once a day (queue 116): the saved addresses are knocked at as by
// hand, and a RouterOS that is no device here is told - once. Nothing is
// scanned until an admin of every site saves a plan.

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/guard"
)

// Plans: where the plan and what was told are kept.
type Plans interface {
	ScanPlan(ctx context.Context) (*fleet.ScanPlan, error)
	ScanRan(ctx context.Context, day string, found []string) (fresh []string, err error)
}

// ByPlan: who starts the scans of the plan, as the page shows it.
const ByPlan = "schedule"

// Daily runs the plan.
type Daily struct {
	Runner *Runner
	Plans  Plans
	Found  func(ranges string, found []Result) // tells the new ones; nil: nobody

	wake  chan struct{}
	after time.Time // a scan whose result could not be kept is not repeated before
}

// retryAfter: the addresses are not knocked at again at every look.
const retryAfter = time.Hour

func NewDaily(r *Runner, p Plans, found func(string, []Result)) *Daily {
	return &Daily{Runner: r, Plans: p, Found: found, wake: make(chan struct{}, 1)}
}

// Changed: the plan was saved; look at it now.
func (d *Daily) Changed() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Loop runs until ctx ends.
func (d *Daily) Loop(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		if err := guard.Err("daily scan", func() error { return d.check(ctx, time.Now()) }); err != nil && ctx.Err() == nil {
			slog.Warn("daily scan", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-d.wake:
		}
	}
}

// check runs the plan when its hour has come and it did not run since. An hour
// that passed while Mayak was off is made up for; a new plan has missed none.
func (d *Daily) check(ctx context.Context, now time.Time) error {
	p, err := d.Plans.ScanPlan(ctx)
	if err != nil || p == nil {
		return err
	}
	due := now
	if now.Hour() < p.Hour {
		if p.LastDay == "" {
			return nil
		}
		due = now.AddDate(0, 0, -1)
	}
	day := due.Format(time.DateOnly)
	if p.LastDay >= day || now.Before(d.after) {
		return nil
	}
	addrs, err := Expand(p.Ranges)
	if err != nil {
		return err
	}
	st, err := d.Runner.Run(ctx, addrs, p.Ranges, Ports{SSH: p.SSH, HTTPS: p.HTTPS, HTTP: p.HTTP}, ByPlan)
	if ErrBusy(err) {
		return nil // somebody scans by hand: at the next look
	}
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return nil // Mayak stops: again after the start
	}
	if st.unmatched != nil { // or every router here would be told as new
		d.after = now.Add(retryAfter)
		return st.unmatched
	}
	var found []Result
	for _, r := range st.Results {
		if r.RouterOS && r.Device == nil && r.Skipped == "" {
			found = append(found, r)
		}
	}
	list := make([]string, len(found))
	for i, r := range found {
		list[i] = r.Address
	}
	fresh, err := d.Plans.ScanRan(ctx, day, list)
	if err != nil {
		d.after = now.Add(retryAfter)
		return err
	}
	slog.Info("daily scan", "addresses", st.Total, "state", st.State, "routeros_not_here", len(found), "new", len(fresh))
	if len(fresh) > 0 && d.Found != nil {
		d.Found(p.Ranges, slices.DeleteFunc(found, func(r Result) bool { return !slices.Contains(fresh, r.Address) }))
	}
	return nil
}
