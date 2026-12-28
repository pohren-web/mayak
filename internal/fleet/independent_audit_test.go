package fleet

import (
	"context"
	"testing"
)

// Independent audit I12: only the pause that was looked at is lifted.
func TestAuditResumeLiftsOnlyThePauseSeen(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	if err := s.PauseSchedules(ctx, 7, "gw-a did not come back"); err != nil {
		t.Fatal(err)
	}
	seen, err := s.SchedulesPaused(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PauseSchedules(ctx, 8, "gw-b did not come back"); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ResumeSchedules(ctx, seen); err != nil || ok {
		t.Errorf("a later pause was lifted unseen: %v %v", ok, err)
	}
	if seen, err = s.SchedulesPaused(ctx); err != nil || seen.ScheduleID != 8 {
		t.Fatalf("the pause now: %+v %v", seen, err)
	}
	if ok, err := s.ResumeSchedules(ctx, seen); err != nil || !ok {
		t.Errorf("not lifted: %v %v", ok, err)
	}
	if p, err := s.SchedulesPaused(ctx); err != nil || p != (Pause{}) {
		t.Errorf("still paused: %+v %v", p, err)
	}
}
