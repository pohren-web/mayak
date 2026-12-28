package fleet

// RouterOS releases and release notes (SPEC M6.6), as last read from the
// upgrade server; the feed state (last check, last error) is a setting row.

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type ReleaseRow struct {
	Channel   string `json:"channel"`
	Version   string `json:"version"`
	Released  int64  `json:"released"`
	CheckedAt int64  `json:"checkedAt"`
}

// SetReleases replaces the known latest version of the channels given.
func (s *Store) SetReleases(ctx context.Context, list []ReleaseRow) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range list {
		if _, err := tx.ExecContext(ctx, `INSERT INTO routeros_releases (channel, version, released, checked_at) VALUES (?,?,?,?)
			ON CONFLICT(channel) DO UPDATE SET version=excluded.version, released=excluded.released, checked_at=excluded.checked_at`,
			r.Channel, r.Version, r.Released, r.CheckedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Releases(ctx context.Context) ([]ReleaseRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT channel, version, released, checked_at FROM routeros_releases`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReleaseRow{}
	for rows.Next() {
		var r ReleaseRow
		if err := rows.Scan(&r.Channel, &r.Version, &r.Released, &r.CheckedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LatestByChannel: channel -> version.
func (s *Store) LatestByChannel(ctx context.Context) (map[string]string, error) {
	list, err := s.Releases(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, r := range list {
		out[r.Channel] = r.Version
	}
	return out, nil
}

func (s *Store) Notes(ctx context.Context, version string) (string, bool, error) {
	var text string
	err := s.DB.QueryRowContext(ctx, `SELECT text FROM routeros_notes WHERE version=?`, version).Scan(&text)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return text, err == nil, err
}

func (s *Store) SaveNotes(ctx context.Context, version, text string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT OR REPLACE INTO routeros_notes (version, text, fetched_at) VALUES (?,?,?)`,
		version, text, time.Now().UnixMilli())
	return err
}

// RefreshNotes stores a version's notes fetched again (SPEC M9.2): changed
// text replaces the stored one, the first text is kept and the change is
// marked. True: the text changed.
func (s *Store) RefreshNotes(ctx context.Context, version, text string) (bool, error) {
	now := time.Now().UnixMilli()
	res, err := s.DB.ExecContext(ctx, `UPDATE routeros_notes SET first_text=COALESCE(first_text, text), text=?, edited_at=?, checked_at=?
		WHERE version=? AND text<>?`, text, now, now, version, text)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return true, nil
	}
	_, err = s.DB.ExecContext(ctx, `UPDATE routeros_notes SET checked_at=? WHERE version=?`, now, version)
	return false, err
}

// NotesEdited: when a version's notes last changed after they were first
// seen (0 = never).
func (s *Store) NotesEdited(ctx context.Context, version string) (int64, error) {
	var at sql.NullInt64
	err := s.DB.QueryRowContext(ctx, `SELECT edited_at FROM routeros_notes WHERE version=?`, version).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return at.Int64, err
}

// NotesHistory: a version's notes as first seen (SPEC M17.9): the first
// text ("" while it never changed), when it was first fetched and when it
// last changed (0: never).
func (s *Store) NotesHistory(ctx context.Context, version string) (first string, firstAt, editedAt int64, err error) {
	var f sql.NullString
	var e sql.NullInt64
	err = s.DB.QueryRowContext(ctx, `SELECT first_text, fetched_at, edited_at FROM routeros_notes WHERE version=?`, version).Scan(&f, &firstAt, &e)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, 0, nil
	}
	return f.String, firstAt, e.Int64, err
}

// InstalledVersions: the RouterOS versions the enabled devices run, with how
// many run each (every device, whoever sees it: the scan works for the fleet).
func (s *Store) InstalledVersions(ctx context.Context) (map[string]int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT routeros, COUNT(*) FROM devices WHERE enabled=1 AND routeros IS NOT NULL AND routeros<>'' GROUP BY routeros`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var v string
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			return nil, err
		}
		out[v] = n
	}
	return out, rows.Err()
}
