package fleet

// The routers Mayak may write to (queue 138, SPEC M16.6, ADR-0005 "Marked
// routers"): devices.write_allowed. None by default.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"mayak/internal/auth"
)

// WriteAllowed: whether the device is marked now. A device that is gone is not.
func (s *Store) WriteAllowed(ctx context.Context, id int64) (bool, error) {
	var on bool
	err := s.DB.QueryRowContext(ctx, "SELECT write_allowed FROM devices WHERE id=?", id).Scan(&on)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return on, err
}

// SetWriteAllowed marks the devices, or takes the mark off.
func (s *Store) SetWriteAllowed(ctx context.Context, ids []int64, on bool) error {
	list, _ := json.Marshal(ids)
	_, err := s.DB.ExecContext(ctx, "UPDATE devices SET write_allowed=?, updated_at="+nowMs+" WHERE id IN (SELECT value FROM json_each(?))", on, string(list))
	return err
}

// WritesMarked: how many devices are marked, of how many that could be.
func (s *Store) WritesMarked(ctx context.Context) (marked, of int, err error) {
	err = s.DB.QueryRowContext(ctx, "SELECT COALESCE(SUM(write_allowed), 0), COUNT(*) FROM devices WHERE method <> 'snmp'").Scan(&marked, &of)
	return marked, of, err
}

// decideWrites is left by migration 0095 when there were devices before it.
const decideWrites = "writes.decide"

// wrote: the devices Mayak was used to write to, as the database shows it by
// their ids: a command or an upgrade was sent to them, they block attackers
// (switched on only where writing is) or an upgrade is planned for them. That
// writing is on now proves nothing: it may be the very start that allows it,
// and then the whole fleet would be marked (write-path audit A4).
const wrote = `method <> 'snmp' AND (ids_block=1
	OR id IN (SELECT device_id FROM ids_blocks)
	OR id IN (SELECT device_id FROM command_results WHERE status NOT IN ('pending', 'held'))
	OR id IN (SELECT json_extract(p.value, '$.deviceId') FROM upgrade_schedules u, json_each(u.plan) p WHERE u.status IN ('pending', 'running')))`

// DecideWrites settles, once, what the mark is for devices that were there
// before it existed. Writing is on (READ_ONLY off): those Mayak was used to
// write to are marked, so their work goes on; the others an admin marks. It is
// off: none is, and switching it on later starts with the first router marked.
// Either way the activity log says so, before it is done. decided: this was
// the time.
func (s *Store) DecideWrites(ctx context.Context, readOnly bool) (marked int, decided bool, err error) {
	if s.Setting(ctx, decideWrites) == "" {
		return 0, false, nil
	}
	_, of, err := s.WritesMarked(ctx)
	if err != nil {
		return 0, false, err
	}
	what := "read-only installation: Mayak may write to no router until an admin marks it"
	if !readOnly {
		if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM devices WHERE "+wrote).Scan(&marked); err != nil {
			return 0, false, err
		}
		what = fmt.Sprintf("Mayak writes only to marked routers from this version on: marked %d of %d, those it has sent commands or upgrades to, that block attackers or have an upgrade planned. The others an admin marks: Devices, Writing to routers", marked, of)
	}
	if _, err := s.logEntry(ctx, (*auth.User)(nil), nil, "write-allowed", "all devices", what); err != nil {
		return 0, false, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	if !readOnly {
		if _, err := tx.ExecContext(ctx, "UPDATE devices SET write_allowed=1 WHERE "+wrote); err != nil {
			return 0, false, err
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM settings WHERE key=?", decideWrites); err != nil {
		return 0, false, err
	}
	return marked, true, tx.Commit()
}
