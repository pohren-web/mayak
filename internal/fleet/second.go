package fleet

// The second address of a device (SPEC M17.8): the address of the same router
// through a second provider. The poller goes there when the first stops
// answering, and comes back when the first answers again; while on the
// first, it checks every few minutes that the second still answers. A
// second address that does not answer is an alert of its own (the
// dashboard's alerts, acknowledgeable): found out before it is needed.

import (
	"context"
	"time"
)

// SecondAddressAlert: the metric name of "the second address does not
// answer" in metric_alerts.
const SecondAddressAlert = "second-address"

// SecondCheck: what the poller learnt about the second address.
type SecondCheck struct {
	Active  bool   // polled at the second address now
	Checked bool   // the second address was tried (OK, Error say how it went)
	OK      bool   // it answered as the pinned router
	Error   string // why not
}

// RecordSecond stores it: a switch (Active other than before) sets the time
// of the switch; a failed check raises the alert, a good one ends it. True:
// stored (the device still has that second address and is enabled).
func (s *Store) RecordSecond(ctx context.Context, t Target, c SecondCheck) (bool, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	sets := "host2_since = CASE WHEN host2_active = ? THEN host2_since ELSE " + nowMs + " END, host2_active = ?"
	args := []any{c.Active, c.Active}
	if c.Checked {
		sets += ", host2_ok = ?, host2_checked_at = " + nowMs + ", host2_error = ?"
		var e any
		if !c.OK {
			e = c.Error
		}
		args = append(args, c.OK, e)
	}
	res, err := tx.ExecContext(ctx, "UPDATE devices SET "+sets+" WHERE id = ? AND enabled = 1 AND host2 = ?", append(args, t.ID, t.Second)...)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	if c.Checked {
		if c.OK {
			_, err = tx.ExecContext(ctx, "DELETE FROM metric_alerts WHERE device_id=? AND metric=?", t.ID, SecondAddressAlert)
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO metric_alerts (device_id, metric, value, threshold, since) VALUES (?,?,0,0,?)
				ON CONFLICT (device_id, metric) DO NOTHING`, t.ID, SecondAddressAlert, time.Now().UnixMilli())
		}
		if err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}
