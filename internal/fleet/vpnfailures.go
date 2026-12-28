package fleet

// VPN logins the routers refused (queue 164), counted by the hour.

import (
	"context"
	"time"
)

// vpnRowsAnHour: a router's names and addresses kept apart within an hour;
// whoever tries more of them is counted without.
const vpnRowsAnHour = 100

// AddVPNFailure counts one refused login.
func (s *Store) AddVPNFailure(ctx context.Context, device int64, at time.Time, kind, name, addr string) error {
	hour := at.UnixMilli() / 3600000
	const upsert = `INSERT INTO vpn_failures (device_id, hour, kind, name, addr, n, last_at) SELECT id, ?, ?, ?, ?, 1, ? FROM devices WHERE id=?
		ON CONFLICT (device_id, hour, kind, name, addr) DO UPDATE SET n = n + 1, last_at = MAX(last_at, excluded.last_at)`
	var rows int
	var there bool
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(kind=? AND name=? AND addr=?), 0) FROM vpn_failures WHERE device_id=? AND hour=?`,
		kind, name, addr, device, hour).Scan(&rows, &there); err != nil {
		return err
	}
	if rows >= vpnRowsAnHour && !there {
		name, addr = "", ""
	}
	_, err := s.DB.ExecContext(ctx, upsert, hour, kind, name, addr, at.UnixMilli(), device)
	return err
}

func (s *Store) PruneVPNFailures(ctx context.Context, before time.Time) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM vpn_failures WHERE hour < ?", before.UnixMilli()/3600000)
	return err
}

// VPNFailure: one row, as kept.
type VPNFailure struct {
	DeviceID, Hour   int64
	Kind, Name, Addr string
	N                int
	LastAt           int64
}

// VPNFailures since then, the newest hour first.
func (s *Store) VPNFailures(ctx context.Context, since time.Time) ([]VPNFailure, error) {
	out := []VPNFailure{}
	err := s.eachRow(ctx, func(scan func(...any) error) error {
		var f VPNFailure
		if err := scan(&f.DeviceID, &f.Hour, &f.Kind, &f.Name, &f.Addr, &f.N, &f.LastAt); err != nil {
			return err
		}
		out = append(out, f)
		return nil
	}, "SELECT device_id, hour, kind, name, addr, n, last_at FROM vpn_failures WHERE hour >= ? ORDER BY hour DESC, device_id, n DESC", since.UnixMilli()/3600000)
	return out, err
}
