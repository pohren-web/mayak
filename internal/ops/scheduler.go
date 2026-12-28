package ops

// Scheduled upgrades (SPEC M6.8): at its time a schedule becomes an upgrade
// run of the user who made it, with the accounts stored for changes (nobody
// is there to give a run-as account), after PlanUpgrade checked it against
// the versions pinned when it was scheduled. A scheduled run that stops — a
// failure, a router that did not come back, a server restart — pauses every
// schedule until someone resumes them; so does a schedule that cannot start,
// and one whose time passed while Mayak was not running (write-path audit A1).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/guard"
	"mayak/internal/poller"
)

type Scheduler struct {
	Store    *fleet.Store
	Runner   *Runner
	Upgrader *Upgrader
	Live     bool
	User     func(ctx context.Context, id int64) (*auth.User, error)
	Every    time.Duration // how often due schedules are looked for (default 15 s)

	// a pause that could not be written yet (REVIEW S2): held here, fail
	// closed, and written again at every tick until the database takes it
	heldPause   string
	heldPauseBy int64

	last, since time.Time // the last tick; since when they have come without a gap
}

// lateAllowed: a schedule whose time passed this long before Mayak was there
// to see it still starts: an update of Mayak itself, a restart of its computer.
const lateAllowed = 15 * time.Minute

// watching notes the tick. After a gap - Mayak was stopped, its computer slept -
// what came due in it was missed. By the wall clock: the other one may stand
// still while a computer sleeps.
func (s *Scheduler) watching(now time.Time) {
	now = now.Round(0)
	if s.last.IsZero() || now.Sub(s.last) > lateAllowed {
		s.since = now
	}
	s.last = now
}

// missed: the time of x passed while nobody was there to start it. Then it is
// not started: a night's upgrade must not reboot routers in working hours.
func (s *Scheduler) missed(x fleet.UpgradeSchedule) bool {
	return time.UnixMilli(x.RunAt).Before(s.since.Add(-lateAllowed))
}

// pause pauses every schedule; when the database refuses, the pause is held
// in memory and nothing starts until it is written.
func (s *Scheduler) pause(ctx context.Context, scheduleID int64, reason string) {
	if err := s.Store.PauseSchedules(ctx, scheduleID, reason); err != nil {
		slog.Error("upgrade schedules: pause not written, held in memory; nothing starts", "schedule", scheduleID, "err", err)
		s.heldPause, s.heldPauseBy = reason, scheduleID
	}
}

func (s *Scheduler) Run(ctx context.Context) {
	every := s.Every
	if every == 0 {
		every = 15 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		guard.Do("upgrade schedules", func() { s.Tick(ctx) })
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick starts what is due and follows what runs.
func (s *Scheduler) Tick(ctx context.Context) {
	s.watching(time.Now())
	if s.heldPause != "" {
		if err := s.Store.PauseSchedules(ctx, s.heldPauseBy, s.heldPause); err != nil {
			slog.Warn("upgrade schedules: held pause still not written; nothing starts", "err", err)
			return
		}
		s.heldPause, s.heldPauseBy = "", 0
	}
	due, err := s.Store.DueUpgradeSchedules(ctx, time.Now())
	if err != nil {
		slog.Warn("upgrade schedules", "err", err)
		return
	}
	for _, x := range due {
		if x.Status == "running" {
			s.follow(ctx, x)
			continue
		}
		if x.Status == "starting" {
			// claimed by a tick that a restart cut off: whether its run began is
			// unknown, so it ends and pauses everything, like an interrupted run
			why := "interrupted while starting (server restart?) - check the routers of this schedule"
			if err := s.Store.ScheduleEndedPaused(ctx, x.ID, "stopped", why, fmt.Sprintf("scheduled upgrade #%d stopped: %s", x.ID, why)); err != nil {
				slog.Warn("upgrade schedule: not ended, tried again at the next tick", "id", x.ID, "err", err)
				return
			}
			s.Store.LogAt(ctx, nil, s.planSites(ctx, x), "upgrade-schedule-stopped", fmt.Sprintf("schedule %d", x.ID), why+" — schedules paused")
			continue
		}
		paused, err := s.Store.SchedulesPaused(ctx)
		if err != nil {
			slog.Warn("upgrade schedules: the pause cannot be read; nothing starts", "err", err)
			return // fail closed: a pause that cannot be read counts as one
		}
		if paused.Reason != "" {
			return // everything waits until someone resumes
		}
		s.start(ctx, x)
	}
}

func (s *Scheduler) fail(ctx context.Context, u *auth.User, x fleet.UpgradeSchedule, why string) {
	reason := fmt.Sprintf("scheduled upgrade #%d did not start: %s", x.ID, why)
	if err := s.Store.ScheduleEndedPaused(ctx, x.ID, "failed", why, reason); err != nil {
		slog.Warn("upgrade schedule: not ended, tried again at the next tick", "id", x.ID, "err", err)
		return // still pending and due: the next tick fails it again
	}
	s.Store.LogAt(ctx, u, s.planSites(ctx, x), "upgrade-schedule-failed", fmt.Sprintf("schedule %d", x.ID), why+" — schedules paused")
	s.Runner.Nudge()
}

func (s *Scheduler) start(ctx context.Context, x fleet.UpgradeSchedule) {
	// Claim it first: a cancel that comes after this is refused, and one that
	// came before makes the claim fail - never a cancelled schedule that runs.
	claimed, err := s.Store.ClaimSchedule(ctx, x.ID)
	if err != nil {
		slog.Warn("upgrade schedule: not claimed, tried again at the next tick", "id", x.ID, "err", err)
		return
	}
	if !claimed {
		return // cancelled (or taken) since it was read
	}
	started := false
	defer func() {
		if !started {
			// put off or ended: back to pending only if still ours (an ended
			// schedule is no longer "starting" and stays as it is)
			if err := s.Store.ReleaseSchedule(ctx, x.ID); err != nil {
				slog.Warn("upgrade schedule: claim not released; the next tick treats it as interrupted", "id", x.ID, "err", err)
			}
		}
	}()
	if x.UserID == nil {
		s.fail(ctx, nil, x, "the user who scheduled it no longer exists")
		return
	}
	u, err := s.User(ctx, *x.UserID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) { // a busy database is no reason to fail it (audit D35)
		slog.Warn("upgrade schedule: its user not read, tried again at the next tick", "id", x.ID, "err", err)
		return
	}
	if err != nil || u == nil {
		s.fail(ctx, nil, x, "the user who scheduled it no longer exists")
		return
	}
	if !u.AtLeast("operator") {
		s.fail(ctx, u, x, u.Username+" may no longer run upgrades")
		return
	}
	if s.missed(x) {
		s.fail(ctx, u, x, "its time, "+time.UnixMilli(x.RunAt).UTC().Format("2006-01-02 15:04")+" UTC, passed while Mayak was not running: schedule it again")
		return
	}
	pinned := map[int64]fleet.ScheduleItem{}
	var ids []int64
	for _, it := range x.Plan {
		pinned[it.DeviceID] = it
		ids = append(ids, it.DeviceID)
	}
	c, err := PlanUpgrade(ctx, s.Store, u, s.Live, ids, pinned, true)
	switch {
	case errors.Is(err, ErrStaleVersions):
		s.fail(ctx, u, x, err.Error())
		return
	case err != nil:
		slog.Warn("upgrade schedule", "id", x.ID, "err", err)
		return // try again at the next tick
	case len(c.Refused) > 0:
		s.fail(ctx, u, x, strings.Join(c.Refused, "; "))
		return
	case len(c.Targets) == 0:
		if err := s.Store.ScheduleEnded(ctx, x.ID, "done", "every router already runs its planned version"); err != nil {
			slog.Warn("upgrade schedule: not ended, tried again at the next tick", "id", x.ID, "err", err)
			return
		}
		s.Store.LogAt(ctx, u, s.planSites(ctx, x), "upgrade-schedule-done", fmt.Sprintf("schedule %d", x.ID), "nothing left to do: "+strings.Join(c.Done, "; "))
		s.Runner.Nudge()
		return
	}
	if s.Runner.Busy(u.ID) {
		return // the user's other run first; next tick
	}
	command := fmt.Sprintf("scheduled upgrade #%d to the versions pinned when scheduled (backup first)\n%s", x.ID, strings.Join(c.Lines(), "\n"))
	job := Job{Kind: "upgrade", Command: command, Safety: Safety{StopAfter: x.StopAfter}, Step: s.Upgrader.Step(poller.Cred{}, c.Plans),
		Timeout: s.Upgrader.Timing.Max + 15*time.Minute}
	runID, err := s.Runner.StartJob(ctx, u, job, c.Targets)
	var busy *DevicesBusyError
	switch {
	case errors.As(err, &busy), errors.Is(err, ErrUserBusy), errors.Is(err, ErrClosing):
		return // a router, or the user, is in another run; next tick (or the next start)
	case err != nil:
		slog.Warn("upgrade schedule", "id", x.ID, "err", err)
		return
	}
	started = true // the run exists: the claim is never handed back from here
	// The run has started; the schedule must say so, or it is not followed.
	// Try again for a while; if the database still refuses, halt the run and
	// pause every schedule so that nothing goes on unseen.
	err = s.Store.ScheduleStarted(ctx, x.ID, runID)
	for i := 0; err != nil && !errors.Is(err, fleet.ErrConflict) && i < 10 && ctx.Err() == nil; i++ {
		time.Sleep(2 * time.Second)
		err = s.Store.ScheduleStarted(ctx, x.ID, runID)
	}
	if err != nil {
		slog.Error("upgrade schedule: run started but not recorded; run halted, schedules paused", "id", x.ID, "run", runID, "err", err)
		s.Runner.Halt(runID, "scheduler: the schedule could not be marked as running")
		s.pause(ctx, x.ID, fmt.Sprintf("scheduled upgrade #%d: run %d started but the schedule could not be marked as running (%v); the run was halted", x.ID, runID, err))
		return
	}
	s.Store.LogAt(ctx, u, s.planSites(ctx, x), "upgrade-schedule-start", fmt.Sprintf("schedule %d", x.ID), fmt.Sprintf("run %d: %d router(s)", runID, len(c.Targets)))
	s.Runner.Nudge()
}

// follow: a running schedule ends with its run; a stopped run pauses the schedules.
func (s *Scheduler) follow(ctx context.Context, x fleet.UpgradeSchedule) {
	if x.RunID == nil {
		return
	}
	// by its number alone: the account may be deleted since (audit D34)
	run, err := s.Store.RunByID(ctx, *x.RunID)
	if err != nil || run.Status == "running" {
		return
	}
	var u *auth.User
	if x.UserID != nil {
		u, _ = s.User(ctx, *x.UserID)
	}
	defer s.Runner.Nudge()
	if run.Status == "done" && run.Failed == 0 && run.Held == 0 {
		if err := s.Store.ScheduleEnded(ctx, x.ID, "done", ""); err != nil {
			slog.Warn("upgrade schedule: not ended, tried again at the next tick", "id", x.ID, "err", err)
		}
		return
	}
	// a failure counts even when the run went on (or had nothing left to hold)
	why := fmt.Sprintf("%d of %d router(s) failed", run.Failed, run.Total)
	if run.StopReason != nil {
		why = *run.StopReason
	}
	if err := s.Store.ScheduleEndedPaused(ctx, x.ID, "stopped", why, fmt.Sprintf("scheduled upgrade #%d stopped: %s", x.ID, why)); err != nil {
		slog.Warn("upgrade schedule: not ended, tried again at the next tick", "id", x.ID, "err", err)
		return // still running: the next tick follows it again
	}
	s.Store.LogAt(ctx, u, s.planSites(ctx, x), "upgrade-schedule-stopped", fmt.Sprintf("schedule %d", x.ID), why+" — schedules paused")
}

// planSites: the sites of a schedule's routers, for the activity log (SPEC M1.4).
func (s *Scheduler) planSites(ctx context.Context, x fleet.UpgradeSchedule) []int64 {
	ids := make([]int64, 0, len(x.Plan))
	for _, it := range x.Plan {
		ids = append(ids, it.DeviceID)
	}
	return s.Store.SitesOfDevices(ctx, ids)
}
