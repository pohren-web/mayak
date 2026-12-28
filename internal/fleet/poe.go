package fleet

// PoE-aware upgrade order (SPEC M6.8): which device powers which over PoE is
// set by hand on the device ("powered by"). An upgrade takes a powered device
// before its PSE; the PSE's reboot cuts the power of everything behind it.

import (
	"context"

	"mayak/internal/auth"
)

// DeviceRef: a device by id and name.
type DeviceRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// PoweredBy: device -> the device powering it, for every device (whoever may
// see them: the order of a run must follow the cables, not the user's scope).
func (s *Store) PoweredBy(ctx context.Context) (map[int64]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, powered_by FROM devices WHERE powered_by IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var id, pse int64
		if err := rows.Scan(&id, &pse); err != nil {
			return nil, err
		}
		out[id] = pse
	}
	return out, rows.Err()
}

// PoELoop: would device id powered by pse close a loop (pse is id, or is
// powered — down any chain — by id)?
func (s *Store) PoELoop(ctx context.Context, id, pse int64) (bool, error) {
	by, err := s.PoweredBy(ctx)
	if err != nil {
		return false, err
	}
	seen := map[int64]bool{}
	for cur, ok := pse, true; ok && !seen[cur]; cur, ok = by[cur] {
		if cur == id {
			return true, nil
		}
		seen[cur] = true
	}
	return false, nil
}

// poeOf fills in the PSE's name and the devices it powers, as far as u sees them.
func (s *Store) poeOf(ctx context.Context, u *auth.User, d *DeviceDetail) error {
	where, args := u.DeviceFilter("d")
	if d.PoweredBy != nil {
		var name string
		err := s.DB.QueryRowContext(ctx, `SELECT d.name FROM devices d WHERE d.id=? AND `+where, append([]any{*d.PoweredBy}, args...)...).Scan(&name)
		if err == nil {
			d.PoweredByName = &name
		}
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT d.id, d.name FROM devices d WHERE d.powered_by=? AND `+where+` ORDER BY d.name`, append([]any{d.ID}, args...)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r DeviceRef
		if err := rows.Scan(&r.ID, &r.Name); err != nil {
			return err
		}
		d.Powers = append(d.Powers, r)
	}
	return rows.Err()
}
