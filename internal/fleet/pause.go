package fleet

// Pausing devices (SPEC M16.2): no polling, no alerts, no "offline" events
// while the owner works on a site or its addresses lead elsewhere (a VPN that
// is up). A paused device is a disabled one — everything that leaves disabled
// devices alone leaves it alone — that remembers the pause and, when a time
// was given, is switched on again by itself. Devices disabled by hand are not
// touched by a pause and not switched on by a resume.

import (
	"context"
	"strings"
	"time"
)

func idList(ids []int64) (string, []any) {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	return strings.TrimSuffix(strings.Repeat("?,", len(ids)), ","), args
}

// Pause the enabled ones of ids (and move the end of a pause already there):
// until = 0 — until resumed by hand. It returns the devices paused.
func (s *Store) Pause(ctx context.Context, ids []int64, until time.Time) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var ms int64
	if !until.IsZero() {
		ms = until.UnixMilli()
	}
	in, args := idList(ids)
	return s.idsOf(ctx, `UPDATE devices SET enabled=0, status='disabled', paused_until=?, updated_at=`+nowMs+`
		WHERE id IN (`+in+`) AND (enabled=1 OR paused_until IS NOT NULL) RETURNING id`, append([]any{ms}, args...)...)
}

// Resume the paused ones of ids: enabled again, "unknown" until polled.
func (s *Store) Resume(ctx context.Context, ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	in, args := idList(ids)
	return s.idsOf(ctx, `UPDATE devices SET enabled=1, status='unknown', paused_until=NULL, updated_at=`+nowMs+`
		WHERE id IN (`+in+`) AND paused_until IS NOT NULL RETURNING id`, args...)
}

// PauseSite marks the site paused until the same time and pauses ids (its
// devices polled now): a device added to it or moved into it while it is
// paused is paused too (PauseIfSitePaused).
func (s *Store) PauseSite(ctx context.Context, site int64, ids []int64, until time.Time) ([]int64, error) {
	var ms int64
	if !until.IsZero() {
		ms = until.UnixMilli()
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE sites SET paused_until=? WHERE id=?`, ms, site); err != nil {
		return nil, err
	}
	return s.Pause(ctx, ids, until)
}

// ResumeSite ends the site's pause and resumes the paused ones of ids.
func (s *Store) ResumeSite(ctx context.Context, site int64, ids []int64) ([]int64, error) {
	if _, err := s.DB.ExecContext(ctx, `UPDATE sites SET paused_until=NULL WHERE id=?`, site); err != nil {
		return nil, err
	}
	return s.Resume(ctx, ids)
}

// PauseIfSitePaused pauses an enabled device whose site is paused, until the
// site's pause ends; it tells whether it did.
func (s *Store) PauseIfSitePaused(ctx context.Context, id int64) (bool, error) {
	ids, err := s.idsOf(ctx, `UPDATE devices SET enabled=0, status='disabled',
		paused_until=(SELECT paused_until FROM sites WHERE sites.id=devices.site_id), updated_at=`+nowMs+`
		WHERE id=? AND enabled=1 AND site_id IN (SELECT id FROM sites WHERE paused_until IS NOT NULL) RETURNING id`, id)
	return len(ids) > 0, err
}

// ResumeDue ends the pauses whose time has come, of sites and of devices.
func (s *Store) ResumeDue(ctx context.Context, now time.Time) ([]int64, error) {
	if _, err := s.DB.ExecContext(ctx, `UPDATE sites SET paused_until=NULL WHERE paused_until > 0 AND paused_until <= ?`, now.UnixMilli()); err != nil {
		return nil, err
	}
	return s.idsOf(ctx, `UPDATE devices SET enabled=1, status='unknown', paused_until=NULL, updated_at=`+nowMs+`
		WHERE paused_until > 0 AND paused_until <= ? RETURNING id`, now.UnixMilli())
}

func (s *Store) idsOf(ctx context.Context, query string, args ...any) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
