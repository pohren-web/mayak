package fleet

// Templates (SPEC M6.5): seen by operators and admins; changed by their
// owner or an admin who sees every site they were made for (REVIEW R15,
// auth.User.MayChange); names are unique regardless of case.

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"mayak/internal/auth"
)

type TemplateRow struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
	Body        string `json:"body"`
	ScriptName  string `json:"scriptName"`
	CreatedBy   string `json:"createdBy"`
	UpdatedBy   string `json:"updatedBy"`
	CreatedAt   int64  `json:"createdAt"`
	UpdatedAt   int64  `json:"updatedAt"`
	// who may change it (REVIEW R15): its owner (nil: none known) and the
	// sites it was made for
	OwnerID *int64    `json:"-"`
	Made    auth.Made `json:"-"`
}

const templateCols = `id, name, kind, COALESCE(description, ''), body, COALESCE(script_name, ''), created_by, updated_by, created_at, updated_at, owner_id, sites`

func scanTemplate(r scanner) (*TemplateRow, error) {
	var t TemplateRow
	var owner sql.NullInt64
	var sites sql.NullString
	err := r.Scan(&t.ID, &t.Name, &t.Kind, &t.Description, &t.Body, &t.ScriptName, &t.CreatedBy, &t.UpdatedBy, &t.CreatedAt, &t.UpdatedAt, &owner, &sites)
	if owner.Valid {
		t.OwnerID = &owner.Int64
	}
	t.Made = madeOf(sites)
	return &t, err
}

func (s *Store) Templates(ctx context.Context) ([]TemplateRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+templateCols+` FROM templates ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TemplateRow{}
	for rows.Next() {
		t, err := scanTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (s *Store) Template(ctx context.Context, id int64) (*TemplateRow, error) {
	t, err := scanTemplate(s.DB.QueryRowContext(ctx, `SELECT `+templateCols+` FROM templates WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fail(ErrNotFound, "template not found")
	}
	return t, err
}

// SaveTemplate adds (id 0) or changes a template; a new one is u's, made
// for the sites u sees. Whether u may change it is the caller's check.
func (s *Store) SaveTemplate(ctx context.Context, id int64, t TemplateRow, u *auth.User) (int64, error) {
	now := time.Now().UnixMilli()
	by := u.Username
	var err error
	if id == 0 {
		var res sql.Result
		res, err = s.DB.ExecContext(ctx, `INSERT INTO templates (name, kind, description, body, script_name, created_by, updated_by, created_at, updated_at, owner_id, sites)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`, t.Name, t.Kind, nullStr(t.Description), t.Body, nullStr(t.ScriptName), by, by, now, now, ownerOf(u), madeText(u.Making()))
		if err == nil {
			id, _ = res.LastInsertId()
		}
	} else {
		var res sql.Result
		res, err = s.DB.ExecContext(ctx, `UPDATE templates SET name=?, kind=?, description=?, body=?, script_name=?, updated_by=?, updated_at=? WHERE id=?`,
			t.Name, t.Kind, nullStr(t.Description), t.Body, nullStr(t.ScriptName), by, now, id)
		if err == nil {
			if n, _ := res.RowsAffected(); n == 0 {
				return 0, fail(ErrNotFound, "template not found")
			}
		}
	}
	if isUnique(err) {
		return 0, fail(ErrConflict, "a template with this name exists")
	}
	return id, err
}

func (s *Store) DeleteTemplate(ctx context.Context, id int64) (string, error) {
	var name string
	if err := s.DB.QueryRowContext(ctx, `DELETE FROM templates WHERE id=? RETURNING name`, id).Scan(&name); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fail(ErrNotFound, "template not found")
		}
		return "", err
	}
	return name, nil
}

// ImportResult counts what an import did.
type ImportResult struct {
	Added    int      `json:"added"`
	Replaced int      `json:"replaced"`
	Renamed  []string `json:"renamed"` // "old → new"
	Skipped  []string `json:"skipped"`
}

// ImportTemplates stores templates in one transaction; a name that exists is
// skipped, replaced, or stored under a free name "name (2)". New ones are
// u's (as SaveTemplate); whether u may replace one is the caller's check.
func (s *Store) ImportTemplates(ctx context.Context, list []TemplateRow, onConflict string, u *auth.User) (ImportResult, error) {
	by := u.Username
	res := ImportResult{Renamed: []string{}, Skipped: []string{}}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	now := time.Now().UnixMilli()
	exists := func(name string) (int64, error) {
		var id int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM templates WHERE name=?`, name).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return id, err
	}
	for _, t := range list {
		id, err := exists(t.Name)
		if err != nil {
			return res, err
		}
		if id != 0 {
			switch onConflict {
			case "skip":
				res.Skipped = append(res.Skipped, t.Name)
				continue
			case "replace":
				if _, err := tx.ExecContext(ctx, `UPDATE templates SET kind=?, description=?, body=?, script_name=?, updated_by=?, updated_at=? WHERE id=?`,
					t.Kind, nullStr(t.Description), t.Body, nullStr(t.ScriptName), by, now, id); err != nil {
					return res, err
				}
				res.Replaced++
				continue
			default: // rename
				old := t.Name
				for n := 2; ; n++ {
					cand := strings.TrimSpace(old) + " (" + strconv.Itoa(n) + ")"
					if other, err := exists(cand); err != nil {
						return res, err
					} else if other == 0 {
						t.Name = cand
						break
					}
				}
				res.Renamed = append(res.Renamed, old+" → "+t.Name)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO templates (name, kind, description, body, script_name, created_by, updated_by, created_at, updated_at, owner_id, sites)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`, t.Name, t.Kind, nullStr(t.Description), t.Body, nullStr(t.ScriptName), by, by, now, now, ownerOf(u), madeText(u.Making())); err != nil {
			return res, err
		}
		res.Added++
	}
	return res, tx.Commit()
}
