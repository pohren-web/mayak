package fleet

// Who dials in to a router, and when last (queue 183).

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"mayak/internal/auth"
)

// VPNUserSnap: one who may dial in, as a poll read it.
type VPNUserSnap struct {
	Name, Service string
	Disabled      bool
	LastOut       *int64 // epoch ms, by the router's clock
	Via           string // connected now, over this
}

func recordVPNUsers(ctx context.Context, tx querier, id int64, list []VPNUserSnap) error {
	at := now().UnixMilli()
	for _, u := range list {
		var seen any
		if u.Via != "" {
			seen = at
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO vpn_users (device_id, name, service, disabled, last_out, seen_at, seen_via, read_at) VALUES (?,?,?,?,?,?,?,?)
			ON CONFLICT (device_id, name) DO UPDATE SET service=excluded.service, disabled=excluded.disabled, last_out=COALESCE(excluded.last_out, last_out),
			seen_at=COALESCE(excluded.seen_at, seen_at), seen_via=CASE WHEN excluded.seen_at IS NULL THEN seen_via ELSE excluded.seen_via END, read_at=excluded.read_at`,
			id, u.Name, u.Service, u.Disabled, u.LastOut, seen, u.Via, at); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM vpn_users WHERE device_id=? AND read_at < ?", id, at)
	return err
}

// sameSession: a hang-up this soon after a poll saw the user connected ends the
// session that was seen (the polls ask every five minutes); a later one ends
// another, and over what that was nobody knows (queue 189).
const sameSession = 15 * time.Minute

// VPNUser as stored.
type VPNUser struct {
	Name     string `json:"name"`
	Service  string `json:"service"`
	Disabled bool   `json:"disabled"`
	UsedAt   *int64 `json:"usedAt"` // epoch ms: connected then, or hung up; nil: never seen
	Via      string `json:"via"`    // over what it came the last time; "": not known
	Now      bool   `json:"now"`    // connected at the last reading, not an hour ago
	ReadAt   int64  `json:"readAt"`
	MovedAt  *int64 `json:"movedAt"` // epoch ms: an admin said they have a new VPN (queue 185)
	MovedBy  string `json:"movedBy"`
}

// Allows: may it dial in over this service?
func (u VPNUser) Allows(service string) bool {
	return !u.Disabled && (u.Service == "any" || u.Service == service)
}

// UsedSince: did it use this service after t, as far as is known: over what it
// came is known only when a poll found it connected.
func (u VPNUser) UsedSince(service string, t time.Time) bool {
	return u.Allows(service) && u.UsedAt != nil && *u.UsedAt >= t.UnixMilli() && (u.Via == "" || u.Via == service)
}

// hangUp: who was connected while marked as moved may hang up a little later.
const hangUp = time.Hour

// Left: has to be moved yet: used this service after t, and was not moved, or
// came back over the old one since.
func (u VPNUser) Left(service string, t time.Time) bool {
	return u.UsedSince(service, t) && (u.MovedAt == nil || *u.UsedAt > *u.MovedAt+hangUp.Milliseconds())
}

// VPNPeople: how many of them came in over any service after t.
func VPNPeople(list []VPNUser, t time.Time) int {
	n := 0
	for _, u := range list {
		if !u.Disabled && u.UsedAt != nil && *u.UsedAt >= t.UnixMilli() {
			n++
		}
	}
	return n
}

// SetVPNMoved marks a user the router has as moved, or takes the mark away.
func (s *Store) SetVPNMoved(ctx context.Context, id int64, name, by string, moved bool) error {
	if !moved {
		_, err := s.DB.ExecContext(ctx, "DELETE FROM vpn_moved WHERE device_id=? AND name=?", id, name)
		return err
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO vpn_moved (device_id, name, at, by_user) SELECT device_id, name, ?, ? FROM vpn_users WHERE device_id=? AND name=?
		ON CONFLICT (device_id, name) DO UPDATE SET at=excluded.at, by_user=excluded.by_user`, now().UnixMilli(), by, id, name)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, fail(ErrNotFound, "no such VPN user on the router"))
	}
	return nil
}

// VPNUsers by device, of the ones u sees.
func (s *Store) VPNUsers(ctx context.Context, u *auth.User) (map[int64][]VPNUser, error) {
	where, args := u.DeviceFilter("d")
	out := map[int64][]VPNUser{}
	err := s.eachRow(ctx, func(scan func(...any) error) error {
		var id int64
		var x VPNUser
		var last, seen, moved sql.NullInt64
		if err := scan(&id, &x.Name, &x.Service, &x.Disabled, &last, &seen, &x.Via, &x.ReadAt, &moved, &x.MovedBy); err != nil {
			return err
		}
		if used := max(last.Int64, seen.Int64); used > 0 {
			x.UsedAt = &used
		}
		if last.Int64 > seen.Int64+sameSession.Milliseconds() {
			x.Via = ""
		}
		x.Now = seen.Valid && seen.Int64 == x.ReadAt && now().UnixMilli()-x.ReadAt < time.Hour.Milliseconds()
		if moved.Valid {
			x.MovedAt = &moved.Int64
		}
		out[id] = append(out[id], x)
		return nil
	}, `SELECT v.device_id, v.name, v.service, v.disabled, v.last_out, v.seen_at, v.seen_via, v.read_at, m.at, COALESCE(m.by_user, '') FROM vpn_users v JOIN devices d ON d.id = v.device_id
		LEFT JOIN vpn_moved m ON m.device_id = v.device_id AND m.name = v.name
		WHERE `+where+` ORDER BY v.device_id, MAX(COALESCE(v.last_out, 0), COALESCE(v.seen_at, 0)) DESC, v.name`, args...)
	return out, err
}
