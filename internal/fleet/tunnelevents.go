package fleet

import (
	"context"
	"time"

	"mayak/internal/auth"
)

// TunnelDays: so long it is remembered when a tunnel went down (queue 209).
const TunnelDays = 30

// TunnelWas: a tunnel changed: it went down or came back.
type TunnelWas struct {
	At int64 `json:"at"` // epoch ms
	Up bool  `json:"up"`
	// it was not on the router for a while (switched off, or made anew) and is
	// there again: what was meanwhile is not known
	Back bool `json:"back,omitempty"`
}

// TunnelTold: so many of the changes are told, the latest; the losses are counted.
const TunnelTold = 12

// noteTunnel keeps that a tunnel changed.
func noteTunnel(ctx context.Context, tx querier, device int64, tunnel string, at int64, up bool) error {
	_, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO tunnel_events (device_id, tunnel, at, up) VALUES (?,?,?,?)", device, tunnel, at, up)
	return err
}

// meetTunnel keeps that a tunnel is there that the read before did not have:
// for the first time (1), or again (2).
func meetTunnel(ctx context.Context, tx querier, device int64, tunnel string, at int64, up bool) error {
	_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO tunnel_events (device_id, tunnel, at, up, first)
		VALUES (?1, ?2, ?3, ?4, CASE WHEN EXISTS (SELECT 1 FROM tunnel_events WHERE device_id = ?1 AND tunnel = ?2) THEN 2 ELSE 1 END)`, device, tunnel, at, up)
	return err
}

// PruneTunnelEvents forgets what is older than TunnelDays; since when a tunnel
// is remembered stays.
func (s *Store) PruneTunnelEvents(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM tunnel_events WHERE first <> 1 AND at < ?", now().Add(-TunnelDays*24*time.Hour).UnixMilli())
	return err
}

type tunnelID struct {
	device int64
	tunnel string
}

type tunnelPast struct {
	from int64 // epoch ms: since when it is remembered, at most TunnelDays ago
	was  []TunnelWas
}

// tunnelPasts of the devices u sees: the changes, the latest first.
func (s *Store) tunnelPasts(ctx context.Context, u *auth.User) (map[tunnelID]*tunnelPast, error) {
	where, args := u.DeviceFilter("d")
	since := now().Add(-TunnelDays * 24 * time.Hour).UnixMilli()
	rows, err := s.DB.QueryContext(ctx, `SELECT e.device_id, e.tunnel, e.at, e.up, e.first FROM tunnel_events e JOIN devices d ON d.id = e.device_id
		WHERE (e.first = 1 OR e.at >= ?) AND `+where+` ORDER BY e.at DESC`, append([]any{since}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[tunnelID]*tunnelPast{}
	for rows.Next() {
		var id tunnelID
		var x TunnelWas
		var first int
		if err := rows.Scan(&id.device, &id.tunnel, &x.At, &x.Up, &first); err != nil {
			return nil, err
		}
		p := out[id]
		if p == nil {
			p = &tunnelPast{}
			out[id] = p
		}
		x.Back = first == 2
		if first == 1 {
			p.from = max(x.At, since)
		} else {
			p.was = append(p.was, x)
		}
	}
	return out, rows.Err()
}
