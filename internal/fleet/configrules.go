package fleet

// The reference configuration (SPEC M7.12, queue 67): the rules. What they
// say about a device is found from its newest backup in internal/api.

import (
	"context"
	"database/sql"
	"errors"

	"mayak/internal/auth"
)

// ConfigRule: a command that must (or must not) be in the configuration of
// every device, of a site's or of a role's.
type ConfigRule struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
	Must    bool   `json:"must"`
	SiteID  *int64 `json:"siteId"`
	Role    string `json:"role"` // "": every role
	Enabled bool   `json:"enabled"`
	By      string `json:"by"`
	Created string `json:"createdAt"`
}

// Covers: is the rule about this device.
func (r ConfigRule) Covers(d ConfigDevice) bool {
	return r.Enabled && (r.Role == "" || r.Role == d.Role) && (r.SiteID == nil || d.SiteID != nil && *d.SiteID == *r.SiteID)
}

const configRuleCols = "id, name, pattern, must, site_id, role, enabled, by_user, created_at"

func scanConfigRule(sc interface{ Scan(...any) error }) (ConfigRule, error) {
	var r ConfigRule
	var created int64
	err := sc.Scan(&r.ID, &r.Name, &r.Pattern, &r.Must, &r.SiteID, &r.Role, &r.Enabled, &r.By, &created)
	r.Created = fmtMs(created)
	return r, err
}

// ConfigRules: the rules about devices u may see: those of every site and
// those of a site of theirs.
func (s *Store) ConfigRules(ctx context.Context, u *auth.User) ([]ConfigRule, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT "+configRuleCols+" FROM config_rules ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConfigRule{}
	for rows.Next() {
		r, err := scanConfigRule(rows)
		if err != nil {
			return nil, err
		}
		if r.SiteID == nil || u.CanAccessSite(r.SiteID) {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// ConfigRule: one rule.
func (s *Store) ConfigRule(ctx context.Context, id int64) (ConfigRule, error) {
	r, err := scanConfigRule(s.DB.QueryRowContext(ctx, "SELECT "+configRuleCols+" FROM config_rules WHERE id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, fail(ErrNotFound, "no such rule")
	}
	return r, err
}

// SaveConfigRule creates (ID 0) or replaces a rule; the caller checked it.
// What was acknowledged about the rule before is about another rule now and
// is dropped.
func (s *Store) SaveConfigRule(ctx context.Context, r ConfigRule) (int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var taken int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM config_rules WHERE name=? AND id<>?", r.Name, r.ID).Scan(&taken); err != nil {
		return 0, err
	}
	if taken > 0 {
		return 0, fail(ErrConflict, "a rule with this name exists")
	}
	if r.ID == 0 {
		res, err := tx.ExecContext(ctx, "INSERT INTO config_rules (name, pattern, must, site_id, role, enabled, by_user, created_at) VALUES (?,?,?,?,?,?,?,?)",
			r.Name, r.Pattern, r.Must, r.SiteID, r.Role, r.Enabled, r.By, now().UnixMilli())
		if err != nil {
			return 0, err
		}
		if r.ID, err = res.LastInsertId(); err != nil {
			return 0, err
		}
		return r.ID, tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM acks WHERE kind=? AND ref=(SELECT name FROM config_rules WHERE id=? AND (name<>? OR pattern<>? OR must<>?))`,
		ConfigRuleKind, r.ID, r.Name, r.Pattern, r.Must); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, "UPDATE config_rules SET name=?, pattern=?, must=?, site_id=?, role=?, enabled=? WHERE id=?",
		r.Name, r.Pattern, r.Must, r.SiteID, r.Role, r.Enabled, r.ID)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, fail(ErrNotFound, "no such rule")
	}
	return r.ID, tx.Commit()
}

// DeleteConfigRule removes a rule and what was acknowledged about it.
func (s *Store) DeleteConfigRule(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM acks WHERE kind=? AND ref=(SELECT name FROM config_rules WHERE id=?)", ConfigRuleKind, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM config_rules WHERE id=?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fail(ErrNotFound, "no such rule")
	}
	return tx.Commit()
}

// ConfigDevice: a device as a rule's scope sees it.
type ConfigDevice struct {
	ID     int64   `json:"deviceId"`
	Name   string  `json:"name"`
	Site   *string `json:"site"`
	SiteID *int64  `json:"-"`
	Role   string  `json:"-"` // set by hand, else told from the model
}

// ConfigDevices: the devices u sees.
func (s *Store) ConfigDevices(ctx context.Context, u *auth.User) ([]ConfigDevice, error) {
	where, args := u.DeviceFilter("d")
	rows, err := s.DB.QueryContext(ctx, "SELECT d.id, d.name, s.name, d.site_id, d.role, d.board FROM devices d LEFT JOIN sites s ON s.id = d.site_id WHERE "+where+" ORDER BY s.name, d.name, d.id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConfigDevice{}
	for rows.Next() {
		var d ConfigDevice
		var role, board *string
		if err := rows.Scan(&d.ID, &d.Name, &d.Site, &d.SiteID, &role, &board); err != nil {
			return nil, err
		}
		if d.Role = RoleOfModel(board); role != nil && *role != "" {
			d.Role = *role
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
