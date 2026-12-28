// Package seed: first-start admin, demo fleet, reset-admin and the account
// commands behind `mayak user add|set-scope` (REVIEW MNT-7).
package seed

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/secret"
)

// EnsureAdmin creates admin/admin (superadmin) when there are no users.
func EnsureAdmin(ctx context.Context, db *sql.DB) (bool, error) {
	var n int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n); err != nil || n > 0 {
		return false, err
	}
	hash, err := auth.HashPassword("admin")
	if err != nil {
		return false, err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO users (username, password_hash, role, full_name, scope_mode, must_change_password)
		VALUES ('admin', ?, 'superadmin', 'Net Admin', 'all', 1)`, hash)
	return err == nil, err
}

// FlagDefaultPasswords marks an "admin" account that still has the password
// "admin" (e.g. adopted from v0.2.0) as having to change it (REVIEW SEC-4).
func FlagDefaultPasswords(ctx context.Context, db *sql.DB) (bool, error) {
	var id int64
	var hash string
	err := db.QueryRowContext(ctx, "SELECT id, password_hash FROM users WHERE username='admin' AND must_change_password=0").Scan(&id, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !auth.SamePassword(hash, "admin") {
		return false, nil
	}
	_, err = db.ExecContext(ctx, "UPDATE users SET must_change_password=1 WHERE id=?", id)
	return err == nil, err
}

// ResetAdmin sets admin's password back to "admin" (creating the account if missing).
func ResetAdmin(ctx context.Context, db *sql.DB) error {
	hash, err := auth.HashPassword("admin")
	if err != nil {
		return err
	}
	res, err := db.ExecContext(ctx, `UPDATE users SET password_hash=?, role='superadmin', scope_mode='all', must_change_password=1,
		updated_at=datetime('now') WHERE username='admin'`, hash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		_, err = db.ExecContext(ctx, `INSERT INTO users (username, password_hash, role, full_name, scope_mode, must_change_password)
			VALUES ('admin', ?, 'superadmin', 'Net Admin', 'all', 1)`, hash)
		return err
	}
	// whoever held a session as admin is signed out; its second factors
	// (TOTP, backup codes, passkeys) go too: whoever runs this on the server
	// controls Mayak anyway, and a lost phone must not lock the last
	// superadmin out (SPEC M1.8)
	for _, q := range []string{
		"DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username='admin')",
		"UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_last_step=0 WHERE username='admin'",
		"DELETE FROM user_backup_codes WHERE user_id = (SELECT id FROM users WHERE username='admin')",
		"DELETE FROM passkeys WHERE user_id = (SELECT id FROM users WHERE username='admin')",
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// SeedDemo fills an empty fleet with 12 simulated devices in 4 sites. The
// addresses are RFC 5737 documentation ranges and every device is tagged
// "demo": never contacted in live mode (REVIEW SEC-16).
func SeedDemo(ctx context.Context, db *sql.DB, box *secret.Box) (bool, error) {
	var n int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM devices").Scan(&n); err != nil || n > 0 {
		return false, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	siteIDs := map[string]int64{}
	for _, s := range []string{"BRANCH-EAST", "BRANCH-NORTH", "BRANCH-SOUTH", "HQ"} {
		var id int64
		err := tx.QueryRowContext(ctx, "SELECT id FROM sites WHERE name=?", s).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			res, err := tx.ExecContext(ctx, "INSERT INTO sites (name, location) VALUES (?, lower(?))", s, s)
			if err != nil {
				return false, err
			}
			id, _ = res.LastInsertId()
		} else if err != nil {
			return false, err
		}
		siteIDs[s] = id
	}
	devices := []struct{ name, host, site, method string }{
		{"east-gw", "192.0.2.1", "BRANCH-EAST", "ssh"}, {"east-ap-1", "192.0.2.2", "BRANCH-EAST", "ssh"},
		{"north-gw", "198.51.100.1", "BRANCH-NORTH", "ssh"}, {"north-switch", "198.51.100.2", "BRANCH-NORTH", "ssh"},
		{"north-ap-1", "198.51.100.3", "BRANCH-NORTH", "ssh"}, {"north-ap-2", "198.51.100.4", "BRANCH-NORTH", "ssh"},
		{"south-gw", "203.0.113.1", "BRANCH-SOUTH", "ssh"}, {"south-ap-1", "203.0.113.248", "BRANCH-SOUTH", "ssh"},
		{"south-ap-2", "203.0.113.249", "BRANCH-SOUTH", "ssh"}, {"hq-switch", "192.0.2.20", "HQ", "ssh"},
		{"hq-gw", "192.0.2.10", "HQ", "rest"}, {"hq-cap-1", "192.0.2.30", "HQ", "snmp"},
	}
	for _, d := range devices {
		kind := "ap"
		switch {
		case strings.Contains(d.name, "switch"):
			kind = "switch"
		case strings.Contains(d.name, "gw"):
			kind = "gateway"
		}
		tags, _ := json.Marshal([]string{"demo", kind})
		pw, err := box.Encrypt("demo-password")
		if err != nil {
			return false, err
		}
		comm, err := box.Encrypt("public")
		if err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO devices (name, host, site_id, method, username, password_enc, snmp_community, tags, notes, ids_source, write_allowed)
			VALUES (?,?,?,?,?,?,?,?,?,1,1)`, d.name, d.host, siteIDs[d.site], d.method, "mayak", pw, comm, string(tags),
			"Demo device — simulated, never contacted in live mode"); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// ---- accounts (CLI) ---------------------------------------------------------------

// UserError is a refusal meant for the operator (non-zero exit, message on stderr).
type UserError struct{ Msg string }

func (e *UserError) Error() string { return e.Msg }

func uerr(format string, a ...any) error { return &UserError{fmt.Sprintf(format, a...)} }

type UserResult struct {
	ID       int64    `json:"id"`
	Username string   `json:"username"`
	Role     string   `json:"role"`
	Sites    []string `json:"sites"`
}

func siteIDs(ctx context.Context, tx *sql.Tx, names []string) ([]int64, error) {
	var ids []int64
	for _, n := range names {
		var id int64
		if err := tx.QueryRowContext(ctx, "SELECT id FROM sites WHERE name=?", n).Scan(&id); errors.Is(err, sql.ErrNoRows) {
			return nil, uerr("no site named %q", n)
		} else if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func setScope(ctx context.Context, tx *sql.Tx, userID int64, all bool, ids []int64) error {
	mode := "sites"
	if all {
		mode = "all"
	}
	if _, err := tx.ExecContext(ctx, "UPDATE users SET scope_mode=? WHERE id=?", mode, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM user_sites WHERE user_id=?", userID); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, "INSERT INTO user_sites (user_id, site_id) VALUES (?,?)", userID, id); err != nil {
			return err
		}
	}
	return nil
}

func result(ctx context.Context, db *sql.DB, id int64) (*UserResult, error) {
	r := &UserResult{ID: id, Sites: []string{}}
	if err := db.QueryRowContext(ctx, "SELECT username, role FROM users WHERE id=?", id).Scan(&r.Username, &r.Role); err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, "SELECT s.name FROM user_sites us JOIN sites s ON s.id = us.site_id WHERE us.user_id=?", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		r.Sites = append(r.Sites, n)
	}
	sort.Strings(r.Sites)
	return r, rows.Err()
}

// AddUser creates an account; sites empty = all sites.
func AddUser(ctx context.Context, db *sql.DB, username, role, fullName, password string, sites []string) (*UserResult, error) {
	if username == "" {
		return nil, uerr("user add: missing <name>")
	}
	if !auth.ValidRole(role) {
		return nil, uerr("--role must be one of: viewer, operator, admin, superadmin")
	}
	if role == "superadmin" && len(sites) > 0 {
		return nil, uerr("a superadmin is always unrestricted; drop --site")
	}
	if msg := auth.CheckPolicy(username, password); msg != "" {
		return nil, uerr("%s", msg)
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return nil, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var exists int
	tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE username=? COLLATE NOCASE", username).Scan(&exists)
	if exists > 0 {
		return nil, uerr("user %q already exists", username)
	}
	ids, err := siteIDs(ctx, tx, sites)
	if err != nil {
		return nil, err
	}
	var fn any
	if fullName != "" {
		fn = fullName
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO users (username, password_hash, role, full_name) VALUES (?,?,?,?)", username, hash, role, fn)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	if err := setScope(ctx, tx, id, len(sites) == 0, ids); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO activity (action, target, detail) VALUES ('user-create', ?, 'cli')", username); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result(ctx, db, id)
}

// SetScope limits an account to sites, or opens all sites.
func SetScope(ctx context.Context, db *sql.DB, username string, all bool, sites []string) (*UserResult, error) {
	if username == "" {
		return nil, uerr("user set-scope: missing <name>")
	}
	if all == (len(sites) > 0) {
		return nil, uerr("user set-scope: give either --site ... or --all")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var id int64
	var role string
	if err := tx.QueryRowContext(ctx, "SELECT id, role FROM users WHERE username=?", username).Scan(&id, &role); errors.Is(err, sql.ErrNoRows) {
		return nil, uerr("no user %q", username)
	} else if err != nil {
		return nil, err
	}
	if role == "superadmin" && !all {
		return nil, uerr("a superadmin is always unrestricted")
	}
	ids, err := siteIDs(ctx, tx, sites)
	if err != nil {
		return nil, err
	}
	if err := setScope(ctx, tx, id, all, ids); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO activity (action, target, detail) VALUES ('user-scope', ?, 'cli')", username); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result(ctx, db, id)
}
