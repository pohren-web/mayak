package fleet

// Bulk command runs (SPEC M6.1–M6.4, ADR-0005). A run and its per-device
// results are private to the user who started it: every read filters by
// that user. Times are epoch ms.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// RunSpec is a run about to start.
type RunSpec struct {
	Kind           string // commands, upgrade
	UserID         int64
	Username       string
	Command        string
	RunAs          string // user name only; "" = the stored accounts
	StopAfter      int
	StopPercent    int
	CheckReachable bool
	Undo           string // what takes the command back, under an undo timer (ADR-0013); "" = none
	UndoAfter      int    // seconds the router waits for the confirmation
}

type Run struct {
	ID             int64   `json:"id"`
	Kind           string  `json:"kind"`
	Username       string  `json:"username"`
	Command        string  `json:"command"`
	RunAs          *string `json:"runAs"`
	StopAfter      int     `json:"stopAfter"`
	StopPercent    int     `json:"stopPercent"`
	CheckReachable bool    `json:"checkReachable"`
	Undo           string  `json:"undo"`
	UndoAfter      int     `json:"undoAfter"`
	Status         string  `json:"status"`
	StopReason     *string `json:"stopReason"`
	Total          int     `json:"total"`
	OK             int     `json:"ok"`
	Failed         int     `json:"failed"`
	Held           int     `json:"held"`
	StartedAt      int64   `json:"startedAt"`
	FinishedAt     *int64  `json:"finishedAt"`
}

type RunResult struct {
	Seq        int     `json:"seq"`
	DeviceID   *int64  `json:"deviceId"`
	DeviceName string  `json:"deviceName"`
	Status     string  `json:"status"`
	Output     *string `json:"output"`
	Error      *string `json:"error"`
	StartedAt  *int64  `json:"startedAt"`
	FinishedAt *int64  `json:"finishedAt"`
}

// runsKept per user: older runs are dropped when a new one starts.
const runsKept = 200

// CreateRun stores a run and its devices, in order, as pending.
func (s *Store) CreateRun(ctx context.Context, spec RunSpec, targets []Target) (int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	kind := spec.Kind
	if kind == "" {
		kind = "commands"
	}
	command, err := s.sealText(spec.Command)
	if err != nil {
		return 0, err
	}
	undo, err := s.sealText(spec.Undo)
	if err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO command_runs (kind, user_id, username, command, run_as, stop_after, stop_percent, check_reachable,
		undo, undo_after, status, total, started_at) VALUES (?,?,?,?,?,?,?,?,?,?, 'running', ?, ?)`,
		kind, spec.UserID, spec.Username, command, nullStr(spec.RunAs), spec.StopAfter, spec.StopPercent, spec.CheckReachable, undo, spec.UndoAfter,
		len(targets), time.Now().UnixMilli())
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	for i, t := range targets {
		if _, err := tx.ExecContext(ctx, `INSERT INTO command_results (run_id, seq, device_id, device_name, status) VALUES (?,?,?,?, 'pending')`,
			id, i, t.ID, t.Name); err != nil {
			return 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM command_runs WHERE user_id = ? AND status <> 'running' AND id NOT IN
		(SELECT id FROM command_runs WHERE user_id = ? ORDER BY id DESC LIMIT ?)`, spec.UserID, spec.UserID, runsKept); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func (s *Store) StartResult(ctx context.Context, runID int64, seq int) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE command_results SET status='running', started_at=? WHERE run_id=? AND seq=?`,
		time.Now().UnixMilli(), runID, seq)
	return err
}

// FinishResult records one device's outcome ("ok" or "failed") and counts it.
func (s *Store) FinishResult(ctx context.Context, runID int64, seq int, status, output, errMsg string) error {
	output, err := s.sealText(output)
	if err != nil {
		return err
	}
	// the error is often the router's own line and may repeat the command, a
	// password included (writes audit W3)
	if errMsg, err = s.sealText(errMsg); err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE command_results SET status=?, output=?, error=?, finished_at=? WHERE run_id=? AND seq=?`,
		status, nullStr(output), nullStr(errMsg), time.Now().UnixMilli(), runID, seq); err != nil {
		return err
	}
	col := "failed"
	if status == "ok" {
		col = "ok"
	}
	if _, err := tx.ExecContext(ctx, `UPDATE command_runs SET `+col+` = `+col+` + 1 WHERE id=?`, runID); err != nil {
		return err
	}
	return tx.Commit()
}

// EndRun: the devices not reached are held (never run later without a new
// confirmation) and the run gets its final status.
func (s *Store) EndRun(ctx context.Context, runID int64, status, reason string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// one still marked running was sent and has no result: never "held", which
	// reads as never sent and may be run again (independent audit I5, I9)
	unknown := noResult
	if status == "interrupted" {
		unknown = cutShort
	}
	res, err := tx.ExecContext(ctx, `UPDATE command_results SET status='failed', error=?, finished_at=? WHERE run_id=? AND status='running'`,
		unknown, time.Now().UnixMilli(), runID)
	if err != nil {
		return err
	}
	cut, _ := res.RowsAffected()
	res, err = tx.ExecContext(ctx, `UPDATE command_results SET status='held', error=? WHERE run_id=? AND status='pending'`,
		nullStr(reason), runID)
	if err != nil {
		return err
	}
	held, _ := res.RowsAffected()
	if _, err := tx.ExecContext(ctx, `UPDATE command_runs SET status=?, stop_reason=?, failed=failed+?, held=held+?, finished_at=? WHERE id=?`,
		status, nullStr(reason), cut, held, time.Now().UnixMilli(), runID); err != nil {
		return err
	}
	return tx.Commit()
}

// InterruptRuns: runs cut by a stop of the server are marked, never resumed
// (SPEC M6.10). A device that was running has an unknown result.
func (s *Store) InterruptRuns(ctx context.Context) (int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM command_runs WHERE status='running'`)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		if err := s.EndRun(ctx, id, "interrupted", "the server stopped during the run"); err != nil {
			return 0, err
		}
		if err := s.logInterrupted(ctx, id); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// logInterrupted: the end of a run no process saw, in the activity log.
func (s *Store) logInterrupted(ctx context.Context, id int64) error {
	x, err := s.RunByID(ctx, id)
	if err != nil {
		return err
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT device_id FROM command_results WHERE run_id=? AND device_id IS NOT NULL", id)
	if err != nil {
		return err
	}
	defer rows.Close()
	var devices []int64
	for rows.Next() {
		var d int64
		if err := rows.Scan(&d); err != nil {
			return err
		}
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	action := "command-run-end"
	if x.Kind == "upgrade" {
		action = "upgrade-run-end"
	}
	s.LogAt(ctx, nil, s.SitesOfDevices(ctx, devices), action, fmt.Sprintf("run %d", id),
		fmt.Sprintf("interrupted: %d ok, %d failed, %d held — the server stopped during the run of %s", x.OK, x.Failed, x.Held, x.Username))
	return nil
}

const runCols = `id, kind, username, command, run_as, stop_after, stop_percent, check_reachable, undo, undo_after, status, stop_reason, total, ok, failed, held, started_at, finished_at`

func (s *Store) scanRun(r scanner) (*Run, error) {
	var x Run
	err := r.Scan(&x.ID, &x.Kind, &x.Username, &x.Command, &x.RunAs, &x.StopAfter, &x.StopPercent, &x.CheckReachable, &x.Undo, &x.UndoAfter, &x.Status, &x.StopReason,
		&x.Total, &x.OK, &x.Failed, &x.Held, &x.StartedAt, &x.FinishedAt)
	x.Command, x.Undo = s.openText(x.Command), s.openText(x.Undo)
	return &x, err
}

// Runs: the user's own runs, newest first.
func (s *Store) Runs(ctx context.Context, userID int64, limit int) ([]Run, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+runCols+` FROM command_runs WHERE user_id=? ORDER BY id DESC LIMIT ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Run{}
	for rows.Next() {
		x, err := s.scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// RunOf: one of the user's runs with its results; another user's run is not found.
func (s *Store) RunOf(ctx context.Context, userID, runID int64) (*Run, []RunResult, error) {
	x, err := s.scanRun(s.DB.QueryRowContext(ctx, `SELECT `+runCols+` FROM command_runs WHERE id=? AND user_id=?`, runID, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, fail(ErrNotFound, "run not found")
	}
	if err != nil {
		return nil, nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT seq, device_id, device_name, status, output, error, started_at, finished_at
		FROM command_results WHERE run_id=? ORDER BY seq`, runID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	res := []RunResult{}
	for rows.Next() {
		var r RunResult
		if err := rows.Scan(&r.Seq, &r.DeviceID, &r.DeviceName, &r.Status, &r.Output, &r.Error, &r.StartedAt, &r.FinishedAt); err != nil {
			return nil, nil, err
		}
		if r.Output != nil {
			*r.Output = s.openText(*r.Output)
		}
		if r.Error != nil {
			*r.Error = s.openText(*r.Error)
		}
		res = append(res, r)
	}
	return x, res, rows.Err()
}

// RunByID: any run, whoever started it - also when that account is deleted
// (the schedules follow their runs by it, audit D34).
func (s *Store) RunByID(ctx context.Context, runID int64) (*Run, error) {
	x, err := s.scanRun(s.DB.QueryRowContext(ctx, `SELECT `+runCols+` FROM command_runs WHERE id=?`, runID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fail(ErrNotFound, "run not found")
	}
	return x, err
}

// sealed marks a text stored encrypted. The text of a command and the answers
// may hold a password (/user set ... password=...), so both are encrypted like
// every other secret (audit D36).
const sealed = "sealed:"

func (s *Store) sealText(text string) (string, error) {
	if text == "" {
		return "", nil
	}
	c, err := s.Box.Encrypt(text)
	return sealed + c, err
}

// openText: a text of before 0.7.43 is not sealed. One that cannot be read
// (another key) says so; the history around it stays readable.
func (s *Store) openText(text string) string {
	c, ok := strings.CutPrefix(text, sealed)
	if !ok {
		return text
	}
	plain, err := s.Box.Decrypt(c)
	if err != nil {
		return "(cannot be decrypted: the encryption key was changed)"
	}
	return plain
}

// cutShort: the error InterruptRuns gives, Mayak's own words.
const cutShort = "the server stopped while the command ran: its result is unknown"

// noResult: as cutShort, when the database did not take the result.
const noResult = "the command was sent, but its result could not be stored: it is unknown"

// SealRuns encrypts the commands and answers stored by versions before
// 0.7.43 and the errors stored before 0.7.50; returns how many texts. secure_delete: the old text is overwritten
// in the file, not just let go of.
func (s *Store) SealRuns(ctx context.Context) (int, error) {
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA secure_delete = ON"); err != nil {
		return 0, err
	}
	defer conn.ExecContext(context.WithoutCancel(ctx), "PRAGMA secure_delete = OFF")
	n := 0
	for _, q := range []struct{ next, set string }{
		{"SELECT id, 0, command FROM command_runs WHERE command <> '' AND substr(command, 1, 7) <> 'sealed:' AND id > ? ORDER BY id LIMIT 1",
			"UPDATE command_runs SET command=? WHERE id=? AND 0=?"},
		{"SELECT run_id, seq, output FROM command_results WHERE output <> '' AND substr(output, 1, 7) <> 'sealed:' AND run_id >= ? ORDER BY run_id, seq LIMIT 1",
			"UPDATE command_results SET output=? WHERE run_id=? AND seq=?"},
		{"SELECT run_id, seq, error FROM command_results WHERE status = 'failed' AND error <> '' AND error NOT IN ('" + cutShort + "', '" + noResult + "') AND substr(error, 1, 7) <> 'sealed:' AND run_id >= ? ORDER BY run_id, seq LIMIT 1",
			"UPDATE command_results SET error=? WHERE run_id=? AND seq=?"},
	} {
		var id, seq int64
		for {
			var text string
			err := conn.QueryRowContext(ctx, q.next, id).Scan(&id, &seq, &text)
			if errors.Is(err, sql.ErrNoRows) {
				break
			}
			if err != nil {
				return n, err
			}
			c, err := s.sealText(text)
			if err != nil {
				return n, err
			}
			if _, err := conn.ExecContext(ctx, q.set, c, id, seq); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// ActiveRun: a run going on right now and the device it is at (SPEC M6.10).
type ActiveRun struct {
	Run
	UserID   *int64
	Devices  []int64 // every device of the run (a deleted one is left out)
	Current  *int64  // the device running now; nil between two devices
	CurName  string
	CurSince *int64
}

// ActiveRuns: every run going on, anybody's — the caller decides what a user
// may see of them.
func (s *Store) ActiveRuns(ctx context.Context) ([]ActiveRun, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+runCols+`, user_id FROM command_runs WHERE status='running' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var out []ActiveRun
	for rows.Next() {
		var a ActiveRun
		if err := rows.Scan(&a.ID, &a.Kind, &a.Username, &a.Command, &a.RunAs, &a.StopAfter, &a.StopPercent, &a.CheckReachable, &a.Undo, &a.UndoAfter, &a.Status, &a.StopReason,
			&a.Total, &a.OK, &a.Failed, &a.Held, &a.StartedAt, &a.FinishedAt, &a.UserID); err != nil {
			rows.Close()
			return nil, err
		}
		a.Command, a.Undo = s.openText(a.Command), s.openText(a.Undo)
		out = append(out, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		res, err := s.DB.QueryContext(ctx, `SELECT device_id, device_name, status, started_at FROM command_results WHERE run_id=? ORDER BY seq`, out[i].ID)
		if err != nil {
			return nil, err
		}
		for res.Next() {
			var id *int64
			var name, status string
			var since *int64
			if err := res.Scan(&id, &name, &status, &since); err != nil {
				res.Close()
				return nil, err
			}
			if id != nil {
				out[i].Devices = append(out[i].Devices, *id)
			}
			if status == "running" {
				out[i].Current, out[i].CurName, out[i].CurSince = id, name, since
			}
		}
		res.Close()
		if err := res.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// RunDevices: the devices of any run, in order (nil: deleted since) — for the
// emergency stop of another user's run (REVIEW R6). No results: not found.
func (s *Store) RunDevices(ctx context.Context, runID int64) ([]*int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT device_id FROM command_results WHERE run_id=? ORDER BY seq`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*int64
	for rows.Next() {
		var id sql.NullInt64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if id.Valid {
			v := id.Int64
			out = append(out, &v)
		} else {
			out = append(out, nil)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fail(ErrNotFound, "run not found")
	}
	return out, nil
}
