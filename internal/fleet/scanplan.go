package fleet

// The scan of addresses once a day (queue 116): the plan, and which addresses
// were told already. What it does is in internal/scan.

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ScanPlan: what is scanned every day, and how the last run went.
type ScanPlan struct {
	Ranges    string `json:"ranges"`
	SSH       int    `json:"ssh"`
	HTTPS     int    `json:"https"`
	HTTP      int    `json:"http"`
	Hour      int    `json:"hour"`
	By        string `json:"by"`
	LastAt    int64  `json:"lastAt"` // epoch ms; 0: not yet
	LastFound int    `json:"lastFound"`
	LastNew   int    `json:"lastNew"`

	LastDay string `json:"-"` // YYYY-MM-DD
}

// scanForget: an address that did not answer for so long is new again.
const scanForget = 90 * 24 * time.Hour

// ScanPlan of the day; nil: none.
func (s *Store) ScanPlan(ctx context.Context) (*ScanPlan, error) {
	var p ScanPlan
	err := s.DB.QueryRowContext(ctx, "SELECT ranges, ssh, https, http, hour, by_user, last_day, last_at, last_found, last_new FROM scan_plan WHERE id = 1").
		Scan(&p.Ranges, &p.SSH, &p.HTTPS, &p.HTTP, &p.Hour, &p.By, &p.LastDay, &p.LastAt, &p.LastFound, &p.LastNew)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

// SaveScanPlan sets or changes the plan. An hour already past today is not
// made up for; what was told stays told.
func (s *Store) SaveScanPlan(ctx context.Context, p ScanPlan) error {
	t, day := now().Local(), ""
	if t.Hour() > p.Hour {
		day = t.Format(time.DateOnly)
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO scan_plan (id, ranges, ssh, https, http, hour, by_user, last_day) VALUES (1,?,?,?,?,?,?,?)
		ON CONFLICT (id) DO UPDATE SET ranges = excluded.ranges, ssh = excluded.ssh, https = excluded.https, http = excluded.http, hour = excluded.hour, by_user = excluded.by_user, last_day = excluded.last_day`,
		p.Ranges, p.SSH, p.HTTPS, p.HTTP, p.Hour, p.By, day)
	return err
}

// DropScanPlan ends the scans; false: there was no plan.
func (s *Store) DropScanPlan(ctx context.Context) (bool, error) {
	res, err := s.DB.ExecContext(ctx, "DELETE FROM scan_plan")
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ScanRan keeps that the plan ran on a day, and returns which of the
// addresses found (RouterOS, no device here) were never told.
func (s *Store) ScanRan(ctx context.Context, day string, found []string) (fresh []string, err error) {
	at := now().UnixMilli()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM scan_told WHERE last_seen < ?", at-scanForget.Milliseconds()); err != nil {
		return nil, err
	}
	for _, a := range found {
		res, err := tx.ExecContext(ctx, "INSERT INTO scan_told (address, first_seen, last_seen) VALUES (?1, ?2, ?2) ON CONFLICT (address) DO NOTHING", a, at)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			fresh = append(fresh, a)
		} else if _, err := tx.ExecContext(ctx, "UPDATE scan_told SET last_seen = ? WHERE address = ?", at, a); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE scan_plan SET last_day = ?, last_at = ?, last_found = ?, last_new = ?", day, at, len(found), len(fresh)); err != nil {
		return nil, err
	}
	return fresh, tx.Commit()
}
