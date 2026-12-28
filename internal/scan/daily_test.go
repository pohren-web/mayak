package scan

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"mayak/internal/fleet"
)

type fakePlans struct {
	plan *fleet.ScanPlan
	told map[string]bool
	runs int
}

func (f *fakePlans) ScanPlan(context.Context) (*fleet.ScanPlan, error) { return f.plan, nil }
func (f *fakePlans) ScanRan(_ context.Context, day string, found []string) (fresh []string, err error) {
	f.runs++
	f.plan.LastDay = day
	for _, a := range found {
		if !f.told[a] {
			f.told[a] = true
			fresh = append(fresh, a)
		}
	}
	return fresh, nil
}

type brokenStore struct{ fakeStore }

func (brokenStore) Recognise(context.Context, []string, map[string][]string) (map[string]fleet.Seen, error) {
	return nil, errors.New("database is locked")
}

func TestDaily(t *testing.T) {
	ctx := context.Background()
	rec := &recorder{asked: map[string]bool{}}
	st := fakeStore{demo: map[string]bool{"10.9.0.2": true},
		seen: map[string]fleet.Seen{"10.9.0.3": {Device: &fleet.Known{ID: 7, Name: "core"}}}}
	plans := &fakePlans{told: map[string]bool{}}
	var told []string
	d := NewDaily(&Runner{Prober: rec, Store: st, Live: true}, plans, func(_ string, found []Result) {
		for _, r := range found {
			told = append(told, r.Address)
		}
	})
	at := func(day, hour int) {
		t.Helper()
		if err := d.check(ctx, time.Date(2026, 12, day, hour, 5, 0, 0, time.Local)); err != nil {
			t.Fatal(err)
		}
	}
	at(1, 12)
	if len(rec.asked) != 0 || plans.runs != 0 {
		t.Fatalf("no plan, yet asked %v", rec.asked)
	}
	plans.plan = &fleet.ScanPlan{Ranges: "10.9.0.1-3 192.0.2.1", SSH: 22, Hour: 10}
	at(1, 9)
	if plans.runs != 0 {
		t.Fatal("ran before its hour")
	}
	at(1, 10)
	at(1, 11)
	if plans.runs != 1 {
		t.Fatalf("%d runs on one day", plans.runs)
	}
	if rec.asked["10.9.0.2"] || rec.asked["192.0.2.1"] {
		t.Errorf("a demo or documentation address was contacted: %v", rec.asked)
	}
	at(2, 23)
	if got := strings.Join(told, " "); plans.runs != 2 || got != "10.9.0.1" {
		t.Errorf("runs %d, told %q; want 2 and 10.9.0.1 once", plans.runs, got)
	}
}

// The devices here cannot be read: nobody is told that all of them are new.
func TestDailyDoesNotGuess(t *testing.T) {
	plans := &fakePlans{told: map[string]bool{}, plan: &fleet.ScanPlan{Ranges: "10.9.0.3", SSH: 22}}
	d := NewDaily(&Runner{Prober: &recorder{asked: map[string]bool{}}, Store: brokenStore{}, Live: true}, plans,
		func(string, []Result) { t.Error("told") })
	if err := d.check(context.Background(), time.Now()); err == nil || plans.runs != 0 {
		t.Errorf("err %v, runs %d", err, plans.runs)
	}
}

// Somebody scans by hand: the plan waits; Mayak stops: it is not a run.
func TestDailyWaitsAndStops(t *testing.T) {
	plans := &fakePlans{told: map[string]bool{}, plan: &fleet.ScanPlan{Ranges: "10.9.0.0/24", SSH: 22}}
	r := &Runner{Prober: Mock{Delay: 50 * time.Millisecond}, Store: fakeStore{}, Concurrency: 1}
	d := NewDaily(r, plans, nil)
	if _, err := r.Start(context.Background(), []netip.Addr{netip.MustParseAddr("10.8.0.1")}, "x", DefaultPorts, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := d.check(context.Background(), time.Now()); err != nil || plans.runs != 0 {
		t.Fatalf("err %v, runs %d", err, plans.runs)
	}
	wait(t, r)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := d.check(ctx, time.Now()); err != nil || plans.runs != 0 {
		t.Errorf("stopped: err %v, runs %d", err, plans.runs)
	}
}
