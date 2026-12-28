package fleet

// Stored values of the Settings page (config.Runtime), as "config.<key>" rows
// of the settings table.

import (
	"context"
	"strings"
)

const settingPrefix = "config."

func (s *Store) StoredSettings(ctx context.Context) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT key, value FROM settings WHERE key LIKE 'config.%'")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[strings.TrimPrefix(k, settingPrefix)] = v
	}
	return out, rows.Err()
}

// SaveSettings stores several values at once (all or none).
func (s *Store) SaveSettings(ctx context.Context, values map[string]string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, v := range values {
		if _, err := tx.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
			settingPrefix+k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM settings WHERE key = ?", settingPrefix+key)
	return err
}
