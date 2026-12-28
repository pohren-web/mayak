package scan

// Findings of the independent check of 2026-12-23
// (the review of 2026-12-23): each test failed before.

import (
	"context"
	"testing"
	"time"

	"mayak/internal/fleet"
)

func TestDailyTroubles(t *testing.T) {
	plans := &fakePlans{told: map[string]bool{}, plan: &fleet.ScanPlan{Ranges: "10.9.0.0/24", SSH: 22, Hour: 3}}
	n := 0
	broken := &Runner{Store: brokenStore{}, Live: true}
	b := NewDaily(broken, plans, nil)
	for i := 0; i < 10; i++ { // five minutes of the loop: a look every 30 s
		rec := &recorder{asked: map[string]bool{}}
		broken.Prober = rec
		b.check(context.Background(), time.Date(2026, 12, 20, 3, 0, 30*i, 0, time.Local))
		n += len(rec.asked)
	}
	if n != 254 || plans.runs != 0 {
		t.Errorf("devices not readable: %d addresses asked in ten looks, want each once; %d runs", n, plans.runs)
	}
	// off from 23:10 to 00:10 with the plan at 23
	rec := &recorder{asked: map[string]bool{}}
	plans.plan.Hour, plans.plan.LastDay = 23, "2026-12-19"
	d := NewDaily(&Runner{Prober: rec, Store: fakeStore{}, Live: true}, plans, nil)
	for _, at := range []time.Time{time.Date(2026, 12, 20, 22, 59, 0, 0, time.Local), time.Date(2026, 12, 21, 0, 10, 0, 0, time.Local), time.Date(2026, 12, 21, 12, 0, 0, 0, time.Local)} {
		d.check(context.Background(), at)
	}
	if plans.runs != 1 || plans.plan.LastDay != "2026-12-20" {
		t.Errorf("off from 23:00 to 00:10: %d runs, last %s", plans.runs, plans.plan.LastDay)
	}
	d.check(context.Background(), time.Date(2026, 12, 21, 23, 0, 0, 0, time.Local))
	if plans.runs != 2 {
		t.Error("the next evening's scan did not run")
	}
}
