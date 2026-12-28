package fleet

// An LTE data plan per device (SPEC M4.8): the month's limit and the share of
// it at which to warn first. What a month used is summed from the traffic
// tiers of the device's LTE interfaces (TrafficSince); a stage is told once a
// month (lte_warnings).

import (
	"context"
	"encoding/json"
	"time"

	"mayak/internal/auth"
)

// LTEPlan: a device with a limit and the names of its LTE interfaces now.
type LTEPlan struct {
	DeviceID int64
	LimitMB  int
	WarnPct  int
	Ifaces   []string
}

// LTEUsage: what a device's LTE interfaces moved since from.
type LTEUsage struct {
	Month   string `json:"month"` // 2026-12
	RxBytes int64  `json:"rxBytes"`
	TxBytes int64  `json:"txBytes"`
	LimitMB *int   `json:"limitMb"`
	WarnPct int    `json:"warnPct"`
}

// SetLTELimit sets or clears (limitMB nil) a device's LTE limit; warnPct
// 1–100 (0 = 80).
func (s *Store) SetLTELimit(ctx context.Context, u *auth.User, id int64, limitMB *int, warnPct int) error {
	if _, err := s.GetDevice(ctx, u, id); err != nil {
		return err
	}
	if limitMB != nil && (*limitMB < 1 || *limitMB > 100_000_000) {
		return fail(ErrInvalid, "limitMb: 1–100000000 (MB), or null for none")
	}
	if warnPct == 0 {
		warnPct = 80
	}
	if warnPct < 1 || warnPct > 100 {
		return fail(ErrInvalid, "warnPct: 1–100")
	}
	_, err := s.DB.ExecContext(ctx, "UPDATE devices SET lte_limit_mb=?, lte_warn_pct=?, updated_at="+nowMs+" WHERE id=?", limitMB, warnPct, id)
	return err
}

// LTEPlans: the devices with a limit, enabled, with at least one LTE
// interface as last read.
func (s *Store) LTEPlans(ctx context.Context) ([]LTEPlan, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, lte_limit_mb, COALESCE(lte_warn_pct, 80), COALESCE(lte, '[]') FROM devices
		WHERE lte_limit_mb IS NOT NULL AND enabled = 1 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LTEPlan
	for rows.Next() {
		var p LTEPlan
		var raw string
		if err := rows.Scan(&p.DeviceID, &p.LimitMB, &p.WarnPct, &raw); err != nil {
			return nil, err
		}
		var list []LTESnap
		if json.Unmarshal([]byte(raw), &list) != nil || len(list) == 0 {
			continue
		}
		for _, l := range list {
			p.Ifaces = append(p.Ifaces, l.Name)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// LTEUsed: the bytes the named interfaces moved since from.
func (s *Store) LTEUsed(ctx context.Context, id int64, ifaces []string, from time.Time) (rx, tx int64, err error) {
	for _, n := range ifaces {
		r, t, err := s.TrafficSince(ctx, id, n, from)
		if err != nil {
			return 0, 0, err
		}
		rx, tx = rx+r, tx+t
	}
	return rx, tx, nil
}

// LTEMonthUsage: a visible device's LTE use this month (now's zone) and its
// plan.
func (s *Store) LTEMonthUsage(ctx context.Context, u *auth.User, id int64, now time.Time) (LTEUsage, error) {
	d, err := s.GetDevice(ctx, u, id)
	if err != nil {
		return LTEUsage{}, err
	}
	from := MonthStart(now)
	names := make([]string, 0, len(d.LTE))
	for _, l := range d.LTE {
		names = append(names, l.Name)
	}
	rx, tx, err := s.LTEUsed(ctx, id, names, from)
	return LTEUsage{Month: from.Format("2006-01"), RxBytes: rx, TxBytes: tx, LimitMB: d.LTELimitMB, WarnPct: d.LTEWarnPct}, err
}

// LTEWarned records that a stage (warning | limit) of a month was told;
// false when it already was.
func (s *Store) LTEWarned(ctx context.Context, id int64, month, stage string, now time.Time) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `INSERT OR IGNORE INTO lte_warnings (device_id, month, stage, at) VALUES (?,?,?,?)`, id, month, stage, now.UnixMilli())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// PruneLTEWarnings forgets the stages of months before this one.
func (s *Store) PruneLTEWarnings(ctx context.Context, month string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM lte_warnings WHERE month <> ?`, month)
	return err
}
