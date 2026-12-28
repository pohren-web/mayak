package fleet

// Scheduled upgrades (SPEC M6.8): the plan — which router from which version
// to which — is pinned when the upgrade is scheduled; the scheduler starts it
// as an upgrade run at its time. Schedules pause (all of them) after a
// scheduled run stops, until someone resumes them. Times are epoch ms.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

// ScheduleItem: one router of a scheduled upgrade, versions pinned.
type ScheduleItem struct {
	DeviceID int64  `json:"deviceId"`
	Name     string `json:"name"`
	From     string `json:"from"`
	To       string `json:"to"`
	Channel  string `json:"channel"`
}

type UpgradeSchedule struct {
	ID         int64          `json:"id"`
	UserID     *int64         `json:"-"`
	Username   string         `json:"username"`
	Note       string         `json:"note"`
	RunAt      int64          `json:"runAt"`
	Plan       []ScheduleItem `json:"plan"`
	StopAfter  int            `json:"stopAfter"`
	Status     string         `json:"status"` // pending, running, done, stopped, failed, cancelled
	Reason     *string        `json:"reason"`
	RunID      *int64         `json:"runId"`
	CreatedAt  int64          `json:"createdAt"`
	StartedAt  *int64         `json:"startedAt"`
	FinishedAt *int64         `json:"finishedAt"`
}

const scheduleCols = `id, user_id, username, COALESCE(note, ''), run_at, plan, stop_after, status, reason, run_id, created_at, started_at, finished_at`

func scanSchedule(r scanner) (*UpgradeSchedule, error) {
	var x UpgradeSchedule
	var plan string
	if err := r.Scan(&x.ID, &x.UserID, &x.Username, &x.Note, &x.RunAt, &plan, &x.StopAfter, &x.Status, &x.Reason, &x.RunID,
		&x.CreatedAt, &x.StartedAt, &x.FinishedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(plan), &x.Plan); err != nil {
		return nil, err
	}
	return &x, nil
}

func (s *Store) CreateUpgradeSchedule(ctx context.Context, x UpgradeSchedule) (int64, error) {
	plan, _ := json.Marshal(x.Plan)
	res, err := s.DB.ExecContext(ctx, `INSERT INTO upgrade_schedules (user_id, username, note, run_at, plan, stop_after, status, created_at)
		VALUES (?,?,?,?,?,?, 'pending', ?)`, x.UserID, x.Username, nullStr(x.Note), x.RunAt, string(plan), x.StopAfter, time.Now().UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) querySchedules(ctx context.Context, where string, args ...any) ([]UpgradeSchedule, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+scheduleCols+` FROM upgrade_schedules `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UpgradeSchedule{}
	for rows.Next() {
		x, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// UpgradeSchedules: the latest 100, the soonest pending first.
func (s *Store) UpgradeSchedules(ctx context.Context) ([]UpgradeSchedule, error) {
	return s.querySchedules(ctx, `ORDER BY status <> 'pending', CASE WHEN status = 'pending' THEN run_at ELSE -id END LIMIT 100`)
}

// UpgradeSchedule: one schedule.
func (s *Store) UpgradeSchedule(ctx context.Context, id int64) (*UpgradeSchedule, error) {
	list, err := s.querySchedules(ctx, `WHERE id=?`, id)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, fail(ErrNotFound, "schedule not found")
	}
	return &list[0], nil
}

// DueUpgradeSchedules: pending ones whose time has come, oldest first; the
// running ones (the scheduler follows their runs); and any left "starting" -
// the scheduler claims one only for the length of a tick, so one found at the
// start of a tick was cut off by a restart.
func (s *Store) DueUpgradeSchedules(ctx context.Context, now time.Time) ([]UpgradeSchedule, error) {
	return s.querySchedules(ctx, `WHERE (status='pending' AND run_at <= ?) OR status IN ('starting','running') ORDER BY run_at, id`, now.UnixMilli())
}

// ClaimSchedule: pending -> starting, before anything is written to a router
// (REVIEW S2). A cancel is allowed only from pending, so of a cancel and a
// start at the same moment exactly one wins; false = it was not pending.
func (s *Store) ClaimSchedule(ctx context.Context, id int64) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `UPDATE upgrade_schedules SET status='starting' WHERE id=? AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ReleaseSchedule: starting -> pending, when the start is put off to the next tick.
func (s *Store) ReleaseSchedule(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE upgrade_schedules SET status='pending' WHERE id=? AND status='starting'`, id)
	return err
}

// ScheduleStarted: running, with the run that carries it out. Only a claimed
// (starting) schedule; anything else is a conflict.
func (s *Store) ScheduleStarted(ctx context.Context, id, runID int64) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE upgrade_schedules SET status='running', run_id=?, started_at=? WHERE id=? AND status='starting'`,
		runID, time.Now().UnixMilli(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fail(ErrConflict, "schedule is not starting")
	}
	return nil
}

// ScheduleEnded: done, stopped, failed or cancelled, with the reason.
func (s *Store) ScheduleEnded(ctx context.Context, id int64, status, reason string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE upgrade_schedules SET status=?, reason=?, finished_at=? WHERE id=? AND status IN ('pending','starting','running')`,
		status, nullStr(reason), time.Now().UnixMilli(), id)
	return err
}

// CancelUpgradeSchedule: only a pending schedule can be cancelled.
func (s *Store) CancelUpgradeSchedule(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE upgrade_schedules SET status='cancelled', finished_at=? WHERE id=? AND status='pending'`,
		time.Now().UnixMilli(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fail(ErrConflict, "only a pending schedule can be cancelled")
	}
	return nil
}

const (
	pausedKey      = "upgrades.paused"
	pausedByKey    = "upgrades.paused.schedule"
	upsertSettings = "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value"
)

// Pause: why scheduled upgrades are paused (Reason "" = they are not), and
// the schedule that paused them — its reason may name its routers, so only
// those who see all of them read it (SPEC M6.10).
type Pause struct {
	Reason     string
	ScheduleID int64
}

func (s *Store) SchedulesPaused(ctx context.Context) (Pause, error) {
	var p Pause
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, pausedKey).Scan(&p.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return Pause{}, nil
	}
	if err != nil {
		return Pause{}, err
	}
	var by string
	if err := s.DB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, pausedByKey).Scan(&by); err == nil {
		p.ScheduleID, _ = strconv.ParseInt(by, 10, 64)
	}
	return p, nil
}

// PauseSchedules / ResumeSchedules: the safety stop of scheduled upgrades
// (its own rows in settings, not config.* values of the Settings page).
func (s *Store) PauseSchedules(ctx context.Context, scheduleID int64, reason string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := pauseIn(ctx, tx, scheduleID, reason); err != nil {
		return err
	}
	return tx.Commit()
}

func pauseIn(ctx context.Context, tx *sql.Tx, scheduleID int64, reason string) error {
	if _, err := tx.ExecContext(ctx, upsertSettings, pausedKey, reason); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, upsertSettings, pausedByKey, strconv.FormatInt(scheduleID, 10))
	return err
}

// ScheduleEndedPaused: a schedule that failed or stopped ends and pauses every
// schedule in one transaction — never one without the other: an ended
// schedule whose pause was lost would let the next scheduled upgrade start.
func (s *Store) ScheduleEndedPaused(ctx context.Context, id int64, status, reason, pause string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE upgrade_schedules SET status=?, reason=?, finished_at=? WHERE id=? AND status IN ('pending','starting','running')`,
		status, nullStr(reason), time.Now().UnixMilli(), id); err != nil {
		return err
	}
	if err := pauseIn(ctx, tx, id, pause); err != nil {
		return err
	}
	return tx.Commit()
}

// ResumeSchedules lifts this pause; false: there is another one by now.
func (s *Store) ResumeSchedules(ctx context.Context, p Pause) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM settings WHERE key IN (?, ?) AND EXISTS (SELECT 1 FROM settings WHERE key=? AND value=?)
		AND COALESCE((SELECT value FROM settings WHERE key=?), '0')=?`, pausedKey, pausedByKey, pausedKey, p.Reason, pausedByKey, strconv.FormatInt(p.ScheduleID, 10))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
