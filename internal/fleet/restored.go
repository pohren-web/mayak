package fleet

// A database put back from a copy (queue 93) goes on from the past. What it
// would do by itself with that past is stopped here, before the server takes
// it: an upgrade that was cancelled, or done, after the copy was made would
// start at once, and alarms of that day would be sent again.

import (
	"context"

	"mayak/internal/auth"
)

// Restored: what the one who restores is told.
type Restored struct {
	Admins   []string `json:"admins"`   // who may sign in and manage everything
	Waiting  int      `json:"waiting"`  // scheduled upgrades: paused until somebody looks at them
	Blocking bool     `json:"blocking"` // automatic blocking of attackers is on in the copy
}

const restoredPause = "the database was restored from a copy: see which of these upgrades are still wanted"

// AfterRestore is run once on the copy, before it becomes the database.
// detail goes into its activity log.
func (s *Store) AfterRestore(ctx context.Context, name, detail string) (Restored, error) {
	r := Restored{Admins: []string{}}
	rows, err := s.DB.QueryContext(ctx, "SELECT username FROM users WHERE role='superadmin' ORDER BY username")
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return r, err
		}
		r.Admins = append(r.Admins, n)
	}
	if err := rows.Err(); err != nil {
		return r, err
	}
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM upgrade_schedules WHERE status='pending'").Scan(&r.Waiting); err != nil {
		return r, err
	}
	r.Blocking = s.Setting(ctx, "config.ids.mode") == "auto"
	if r.Waiting > 0 {
		if err := s.PauseSchedules(ctx, 0, restoredPause); err != nil {
			return r, err
		}
	}
	// they stay on the webhook's page and can be sent from there
	if _, err := s.DB.ExecContext(ctx, "UPDATE webhook_failures SET next_at=NULL WHERE next_at IS NOT NULL"); err != nil {
		return r, err
	}
	_, err = s.logEntry(ctx, (*auth.User)(nil), nil, "db-restore", name, detail)
	return r, err
}
