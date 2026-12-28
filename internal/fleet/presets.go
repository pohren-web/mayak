package fleet

// Presets (SPEC M6.8): named filters to pick routers again. A filter may
// name sites, so a preset is listed only to users who see every site it was
// made for; it is changed by its owner or an admin of those sites (REVIEW
// R21, auth.User.Covers / MayChange). Names are unique regardless of case.

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"mayak/internal/auth"
)

type Preset struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Filter    string `json:"filter"`
	CreatedBy string `json:"createdBy"`
	UpdatedBy string `json:"updatedBy"`
	CreatedAt int64  `json:"createdAt"`
	UpdatedAt int64  `json:"updatedAt"`
	MayChange bool   `json:"mayChange"` // for the user who listed it
	// its owner (nil: none known) and the sites it was made for
	OwnerID *int64    `json:"-"`
	Made    auth.Made `json:"-"`
}

const presetCols = `id, name, filter, created_by, updated_by, created_at, updated_at, owner_id, sites`

func scanPreset(r scanner, u *auth.User) (*Preset, error) {
	var p Preset
	var owner sql.NullInt64
	var sites sql.NullString
	if err := r.Scan(&p.ID, &p.Name, &p.Filter, &p.CreatedBy, &p.UpdatedBy, &p.CreatedAt, &p.UpdatedAt, &owner, &sites); err != nil {
		return nil, err
	}
	if owner.Valid {
		p.OwnerID = &owner.Int64
	}
	p.Made = madeOf(sites)
	p.MayChange = u.MayChange(p.OwnerID, p.Made)
	return &p, nil
}

// Presets: those u sees, by name.
func (s *Store) Presets(ctx context.Context, u *auth.User) ([]Preset, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+presetCols+` FROM presets ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Preset{}
	for rows.Next() {
		p, err := scanPreset(rows, u)
		if err != nil {
			return nil, err
		}
		if u.Covers(p.Made) {
			out = append(out, *p)
		}
	}
	return out, rows.Err()
}

// Preset: one u sees (not found otherwise).
func (s *Store) Preset(ctx context.Context, u *auth.User, id int64) (*Preset, error) {
	p, err := scanPreset(s.DB.QueryRowContext(ctx, `SELECT `+presetCols+` FROM presets WHERE id=?`, id), u)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !u.Covers(p.Made)) {
		return nil, fail(ErrNotFound, "preset not found")
	}
	return p, err
}

// SavePreset adds (id 0) or changes a preset; a new one is u's, made for the
// sites u sees. Whether u may change it is the caller's check.
func (s *Store) SavePreset(ctx context.Context, id int64, name, filter string, u *auth.User) (int64, error) {
	now := time.Now().UnixMilli()
	by := u.Username
	var err error
	if id == 0 {
		var res sql.Result
		res, err = s.DB.ExecContext(ctx, `INSERT INTO presets (name, filter, created_by, updated_by, created_at, updated_at, owner_id, sites) VALUES (?,?,?,?,?,?,?,?)`,
			name, filter, by, by, now, now, ownerOf(u), madeText(u.Making()))
		if err == nil {
			id, _ = res.LastInsertId()
		}
	} else {
		var res sql.Result
		res, err = s.DB.ExecContext(ctx, `UPDATE presets SET name=?, filter=?, updated_by=?, updated_at=? WHERE id=?`, name, filter, by, now, id)
		if err == nil {
			if n, _ := res.RowsAffected(); n == 0 {
				return 0, fail(ErrNotFound, "preset not found")
			}
		}
	}
	if isUnique(err) {
		return 0, fail(ErrConflict, "a preset with this name exists")
	}
	return id, err
}

func (s *Store) DeletePreset(ctx context.Context, id int64) (string, error) {
	var name string
	if err := s.DB.QueryRowContext(ctx, `DELETE FROM presets WHERE id=? RETURNING name`, id).Scan(&name); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fail(ErrNotFound, "preset not found")
		}
		return "", err
	}
	return name, nil
}
