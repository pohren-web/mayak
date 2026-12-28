package fleet

// Results of device actions (SPEC M4.3, M4.12, ADR-0005) that are kept with
// the device: the IP services as re-read right after a change, and the last
// update check.

import (
	"context"
	"time"
)

func replaceServices(ctx context.Context, tx querier, id int64, list []ServiceSnap) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM device_services WHERE device_id=?", id); err != nil {
		return err
	}
	for _, sv := range list {
		if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO device_services (device_id, name, port, disabled, allowed) VALUES (?,?,?,?,?)",
			id, sv.Name, sv.Port, sv.Disabled, nullStr(sv.Allowed)); err != nil {
			return err
		}
	}
	return nil
}

// SetServices stores the IP services read back after a change, so the
// device page shows the router's answer at once (not at the next slow poll).
func (s *Store) SetServices(ctx context.Context, id int64, list []ServiceSnap) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := replaceServices(ctx, tx, id, list); err != nil {
		return err
	}
	return tx.Commit()
}

// SetUpdateCheck stores the answer of an update check.
func (s *Store) SetUpdateCheck(ctx context.Context, id int64, latest, status string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE devices SET update_latest=?, update_status=?, update_checked_at=`+nowMs+` WHERE id=?`,
		nullStr(latest), nullStr(status), id)
	return err
}

// SetUpdateChannel stores the channel read back from the router after a
// change made here, and the one it had before (undo).
func (s *Store) SetUpdateChannel(ctx context.Context, id int64, channel, previous string) error {
	s.channelSet.Store(id, time.Now())
	_, err := s.DB.ExecContext(ctx, `UPDATE devices SET update_channel=?, previous_channel=? WHERE id=?`, channel, nullStr(previous), id)
	return err
}

// ChannelOf: the channel a router installs from — its update channel when
// read, else the channel of the build it runs.
func ChannelOf(d *Device) string {
	if d.UpdateChannel != nil && *d.UpdateChannel != "" {
		return *d.UpdateChannel
	}
	if d.Channel != nil {
		return *d.Channel
	}
	return ""
}
