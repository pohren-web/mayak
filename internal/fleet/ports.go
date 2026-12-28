package fleet

// Watched ports (queue 90, SPEC M4.1): the interfaces chosen on a device
// page whose going down and coming up the webhooks are told. A setting of
// Mayak; nothing on the router changes and nothing more is read from it.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"

	"mayak/internal/auth"
)

// MaxWatchedPorts on one device.
const MaxWatchedPorts = 32

// WatchPorts chooses the interfaces watched, by name: ones the router has,
// or that were watched before (a modem or a tunnel comes and goes).
func (s *Store) WatchPorts(ctx context.Context, u *auth.User, id int64, names []string) ([]string, error) {
	if _, err := s.GetDevice(ctx, u, id); err != nil {
		return nil, err
	}
	known, err := s.KnownInterfaces(ctx, id)
	if err != nil {
		return nil, err
	}
	before, err := s.watchedPorts(ctx, id)
	if err != nil {
		return nil, err
	}
	clean := []string{}
	for _, n := range names {
		if _, ok := known[n]; !ok && !slices.Contains(before, n) {
			return nil, fail(ErrInvalid, "ports: the router has no interface with the name "+strconv.Quote(n))
		}
		if !slices.Contains(clean, n) {
			clean = append(clean, n)
		}
	}
	if len(clean) > MaxWatchedPorts {
		return nil, fail(ErrInvalid, "ports: at most 32 watched on a device")
	}
	var v any
	if len(clean) > 0 {
		b, _ := json.Marshal(clean)
		v = string(b)
	}
	_, err = s.DB.ExecContext(ctx, "UPDATE devices SET watched_ports=?, updated_at="+nowMs+" WHERE id=?", v, id)
	return clean, err
}

func (s *Store) watchedPorts(ctx context.Context, id int64) ([]string, error) {
	var v sql.NullString
	if err := s.DB.QueryRowContext(ctx, "SELECT watched_ports FROM devices WHERE id=?", id).Scan(&v); err != nil {
		return nil, err
	}
	return parseWatched(v), nil
}

// PortRunning: whether a watched interface ran at the last poll (one the
// router no longer has does not); known is false when it is not watched (any
// more) or the device is gone.
func (s *Store) PortRunning(ctx context.Context, deviceID int64, name string) (running, known bool) {
	if list, err := s.watchedPorts(ctx, deviceID); err != nil || !slices.Contains(list, name) {
		return false, false
	}
	var r, off bool
	err := s.DB.QueryRowContext(ctx, "SELECT running, disabled FROM interfaces WHERE device_id=? AND name=?", deviceID, name).Scan(&r, &off)
	if errors.Is(err, sql.ErrNoRows) {
		return false, true
	}
	return r && !off, err == nil
}
