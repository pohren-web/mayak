package fleet

import (
	"context"
	"time"
)

// CVERow: one CVE as kept (SPEC M9.1); Data is its JSON (internal/cves).
type CVERow struct {
	ID        string
	Published string
	Modified  string
	Data      string
}

// ReplaceCVEs keeps exactly rows (a full pull): CVEs no longer listed are
// removed, the others replaced; their first sighting stays. Returns the ids
// not kept before.
func (s *Store) ReplaceCVEs(ctx context.Context, rows []CVERow) ([]string, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	known := map[string]bool{}
	list, err := tx.QueryContext(ctx, "SELECT id FROM cves")
	if err != nil {
		return nil, err
	}
	for list.Next() {
		var id string
		if err := list.Scan(&id); err != nil {
			list.Close()
			return nil, err
		}
		known[id] = true
	}
	list.Close()
	if err := list.Err(); err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	keep := map[string]bool{}
	added := []string{}
	for _, r := range rows {
		keep[r.ID] = true
		if !known[r.ID] {
			added = append(added, r.ID)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cves (id, published, modified, data, first_seen) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET published=excluded.published, modified=excluded.modified, data=excluded.data`,
			r.ID, r.Published, r.Modified, r.Data, now); err != nil {
			return nil, err
		}
	}
	for id := range known {
		if !keep[id] {
			if _, err := tx.ExecContext(ctx, "DELETE FROM cves WHERE id=?", id); err != nil {
				return nil, err
			}
		}
	}
	return added, tx.Commit()
}

// CountCVEs: how many CVEs are kept.
func (s *Store) CountCVEs(ctx context.Context) (n int, err error) {
	err = s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM cves").Scan(&n)
	return n, err
}

// CVERows: every CVE kept.
func (s *Store) CVERows(ctx context.Context) ([]CVERow, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT id, published, modified, data FROM cves ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CVERow{}
	for rows.Next() {
		var r CVERow
		if err := rows.Scan(&r.ID, &r.Published, &r.Modified, &r.Data); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// NewCVEs: the CVEs first seen since t. None when every CVE kept is that
// new: the list was only just fetched for the first time, which is no news.
func (s *Store) NewCVEs(ctx context.Context, t time.Time) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM cves WHERE first_seen >= ?1 AND EXISTS (SELECT 1 FROM cves WHERE first_seen < ?1) ORDER BY id`, t.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
