package fleet

// What an admin has written down for the day a router has to be put back (SPEC
// M7.14, queue 158). Mayak keeps which passwords and keys were noted, by their
// place in the configuration, and never the passwords.

import (
	"context"
	"encoding/json"
	"time"
)

// RestoreNote: the items noted for a device, by whom and when.
type RestoreNote struct {
	Items []string `json:"-"`
	By    string   `json:"by"`
	At    int64    `json:"at"`
}

// RestoreNotes by device. Which devices somebody may see, the caller knows.
func (s *Store) RestoreNotes(ctx context.Context) (map[int64]RestoreNote, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT device_id, items, by_user, at FROM restore_notes")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]RestoreNote{}
	for rows.Next() {
		var id int64
		var raw string
		var n RestoreNote
		if err := rows.Scan(&id, &raw, &n.By, &n.At); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &n.Items); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// SetRestoreNote: items are written down; nil takes the note away.
func (s *Store) SetRestoreNote(ctx context.Context, deviceID int64, items []string, by string) error {
	if items == nil {
		_, err := s.DB.ExecContext(ctx, "DELETE FROM restore_notes WHERE device_id=?", deviceID)
		return err
	}
	raw, _ := json.Marshal(items)
	_, err := s.DB.ExecContext(ctx, `INSERT INTO restore_notes (device_id, items, by_user, at) VALUES (?,?,?,?)
		ON CONFLICT(device_id) DO UPDATE SET items=excluded.items, by_user=excluded.by_user, at=excluded.at`, deviceID, string(raw), by, time.Now().UnixMilli())
	return err
}
