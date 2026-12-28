package fleet

// What the login watch knows of each router's messages and log (queue 81):
// kept, as a quiet router sends little and a restart must not forget it.

import (
	"context"
	"database/sql"
)

// Heard: how a router's syslog last came, and how reading its log went
// (epoch ms; 0: never).
type Heard struct {
	TrustedAt int64 // over TCP from its management address, as a CEF event
	// TrustedSince: the first of them after which no week went by without one
	TrustedSince int64
	OtherAt      int64  // any other way, from an address of its own
	LoginAt      int64  // a login message that proves itself (ADR-0011)
	LogAt        int64  // its own log was asked last
	LogError     string // "" = it was read
	OwnAt        int64  // the last login of Mayak itself found in its own log
	OwnIP        string // where the router saw it come from
}

// heardGap: a longer silence of the trusted way, and TrustedSince begins anew
// (ms; ids.heardLately, after which the Security page calls it silent).
const heardGap = 7 * 24 * 3600 * 1000

// SaveHeard keeps the later of the times stored and given (0: leaves it).
func (s *Store) SaveHeard(ctx context.Context, device, trusted, other, login int64) error {
	at := func(ms int64) any {
		if ms == 0 {
			return nil
		}
		return ms
	}
	later := func(col string) string {
		return col + "=COALESCE(max(" + col + ", excluded." + col + "), " + col + ", excluded." + col + ")"
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ids_heard (device_id, trusted_at, trusted_since, other_at, login_at) SELECT id, ?, ?, ?, ? FROM devices WHERE id=?
		ON CONFLICT (device_id) DO UPDATE SET `+later("trusted_at")+", "+later("other_at")+", "+later("login_at")+`,
		trusted_since=CASE WHEN excluded.trusted_at IS NULL THEN trusted_since
			WHEN trusted_since IS NULL OR excluded.trusted_at - trusted_at > ? THEN excluded.trusted_at ELSE trusted_since END`,
		at(trusted), at(trusted), at(other), at(login), device, heardGap)
	return err
}

// SaveLogRead keeps how reading the router's own log went ("" = read).
func (s *Store) SaveLogRead(ctx context.Context, device, at int64, failed string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ids_heard (device_id, log_at, log_error) SELECT id, ?, ? FROM devices WHERE id=?
		ON CONFLICT (device_id) DO UPDATE SET log_at=excluded.log_at, log_error=excluded.log_error`, at, failed, device)
	return err
}

// SaveOwnOn keeps that the router's own log shows a login of Mayak from ip.
func (s *Store) SaveOwnOn(ctx context.Context, device, at int64, ip string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ids_heard (device_id, own_at, own_ip) SELECT id, ?, ? FROM devices WHERE id=?
		ON CONFLICT (device_id) DO UPDATE SET own_at=excluded.own_at, own_ip=excluded.own_ip WHERE own_at IS NULL OR own_at <= excluded.own_at`, at, ip, device)
	return err
}

// HeardAll: by device; one never heard of is not in it.
func (s *Store) HeardAll(ctx context.Context) (map[int64]Heard, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT device_id, trusted_at, trusted_since, other_at, login_at, log_at, log_error, own_at, COALESCE(own_ip, '') FROM ids_heard")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]Heard{}
	for rows.Next() {
		var id int64
		var trusted, since, other, login, log, own sql.NullInt64
		var h Heard
		if err := rows.Scan(&id, &trusted, &since, &other, &login, &log, &h.LogError, &own, &h.OwnIP); err != nil {
			return nil, err
		}
		h.TrustedAt, h.OtherAt, h.LoginAt, h.LogAt, h.OwnAt = trusted.Int64, other.Int64, login.Int64, log.Int64, own.Int64
		h.TrustedSince = since.Int64
		out[id] = h
	}
	return out, rows.Err()
}
