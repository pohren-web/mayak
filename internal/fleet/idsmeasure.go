package fleet

// The measurement before auto mode (queue 87): the hours the login watch
// really watched, and since when it counts by the same rules. What it means
// is worked out in internal/ids/measure.go.

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// WatchedHour: one clock hour (At: its start, epoch ms) of the login watch.
type WatchedHour struct {
	At       int64
	Minutes  int // of it, while the watch ran
	Messages int // syslog lines of the routers in it
}

// NoteWatched: the watch ran from from until to (the same hour, or the end of
// the one before); the routers' lines received meanwhile are counted.
func (s *Store) NoteWatched(ctx context.Context, from, to time.Time) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ids_watched (hour, minutes, messages)
		SELECT ?, ?, COUNT(*) FROM logs WHERE ts >= ? AND ts < ? AND device_id IS NOT NULL AND COALESCE(by_name, 0) = 0
		ON CONFLICT (hour) DO UPDATE SET minutes = MIN(60, minutes + excluded.minutes), messages = messages + excluded.messages`,
		to.UnixMilli()/3600000, int(to.Sub(from).Round(time.Minute)/time.Minute), from.UnixMilli(), to.UnixMilli())
	return err
}

// WatchedHours since then (epoch ms), oldest first; one that is missing was
// not watched.
func (s *Store) WatchedHours(ctx context.Context, since int64) ([]WatchedHour, error) {
	out := []WatchedHour{}
	err := s.eachRow(ctx, func(scan func(...any) error) error {
		var h WatchedHour
		if err := scan(&h.At, &h.Minutes, &h.Messages); err != nil {
			return err
		}
		h.At *= 3600000
		out = append(out, h)
		return nil
	}, "SELECT hour, minutes, messages FROM ids_watched WHERE hour >= ? ORDER BY hour", since/3600000)
	return out, err
}

func (s *Store) PruneWatched(ctx context.Context, before int64) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM ids_watched WHERE hour < ?", before/3600000)
	return err
}

// Measure: since when (epoch ms) the watch counts by which rules; 0: not begun.
func (s *Store) Measure(ctx context.Context) (since int64, rules string, err error) {
	err = s.DB.QueryRowContext(ctx, "SELECT since, rules FROM ids_measure WHERE id=1").Scan(&since, &rules)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	return since, rules, err
}

func (s *Store) BeginMeasure(ctx context.Context, since int64, rules string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ids_measure (id, since, rules) VALUES (1, ?, ?)
		ON CONFLICT (id) DO UPDATE SET since = excluded.since, rules = excluded.rules`, since, rules)
	return err
}

// WatchSettingsChanged: when somebody last changed how the login watch counts
// (epoch ms; 0: not in the activity log).
func (s *Store) WatchSettingsChanged(ctx context.Context) (int64, error) {
	var at sql.NullInt64
	err := s.DB.QueryRowContext(ctx, `SELECT CAST(strftime('%s', MAX(ts)) AS INTEGER) * 1000 FROM activity WHERE action='settings-change' AND (
		detail LIKE '%ids.threshold: %' OR detail LIKE '%ids.window: %' OR detail LIKE '%ids.denied: %' OR
		detail LIKE '%ids.mode: off -> %' OR detail LIKE '%ids.mode: % -> off%')`).Scan(&at)
	return at.Int64, err
}
