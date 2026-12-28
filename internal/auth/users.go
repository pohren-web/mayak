package auth

// Account administration for superadmins (SPEC M1.1, M1.3, M1.5, M14): list,
// create, change role and site scope, reset the password, sign out, delete.
// The last superadmin can be neither demoted nor deleted.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
	ErrBadInput = errors.New("invalid input")
)

// InputError carries a message safe to show; Kind is ErrNotFound,
// ErrConflict or ErrBadInput.
type InputError struct {
	Kind error
	Msg  string
}

func (e *InputError) Error() string { return e.Msg }
func (e *InputError) Unwrap() error { return e.Kind }

func bad(format string, a ...any) error {
	return &InputError{ErrBadInput, fmt.Sprintf(format, a...)}
}

var usernameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

// UserInfo is the administration view of an account (never a hash).
type UserInfo struct {
	ID                 int64   `json:"id"`
	Username           string  `json:"username"`
	FullName           *string `json:"fullName"`
	Role               string  `json:"role"`
	AllSites           bool    `json:"allSites"`
	SiteIDs            []int64 `json:"siteIds"`
	MustChangePassword bool    `json:"mustChangePassword"`
	CreatedAt          string  `json:"createdAt"`
	LastSeen           *int64  `json:"lastSeen"` // epoch ms of the latest session activity
	Sessions           int     `json:"sessions"`
	TwoFactor          bool    `json:"twoFactor"`
	Kiosk              bool    `json:"kiosk"` // SPEC M16.10
}

func (s *Service) ListUsers(ctx context.Context) ([]UserInfo, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT u.id, u.username, u.full_name, u.role, u.scope_mode, u.must_change_password, u.created_at,
		(SELECT MAX(last_used_at) FROM sessions WHERE user_id = u.id), (SELECT COUNT(*) FROM sessions WHERE user_id = u.id),
		(u.totp_secret IS NOT NULL OR EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = u.id)), u.kiosk
		FROM users u ORDER BY u.username`)
	if err != nil {
		return nil, err
	}
	out := []UserInfo{}
	for rows.Next() {
		var u UserInfo
		var mode string
		if err := rows.Scan(&u.ID, &u.Username, &u.FullName, &u.Role, &mode, &u.MustChangePassword, &u.CreatedAt, &u.LastSeen, &u.Sessions, &u.TwoFactor, &u.Kiosk); err != nil {
			rows.Close()
			return nil, err
		}
		u.AllSites = u.Role == "superadmin" || mode != "sites"
		u.SiteIDs = []int64{}
		out = append(out, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].AllSites {
			continue
		}
		if out[i].SiteIDs, err = idList(ctx, s.DB, "SELECT site_id FROM user_sites WHERE user_id=? ORDER BY site_id", out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type querier interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}

func idList(ctx context.Context, db querier, q string, id int64) ([]int64, error) {
	rows, err := db.QueryContext(ctx, q, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var sid int64
		if err := rows.Scan(&sid); err != nil {
			return nil, err
		}
		ids = append(ids, sid)
	}
	return ids, rows.Err()
}

// UserInput: absent fields keep their value on update.
type UserInput struct {
	Username *string  `json:"username"`
	FullName *string  `json:"fullName"`
	Role     *string  `json:"role"`
	AllSites *bool    `json:"allSites"`
	SiteIDs  *[]int64 `json:"siteIds"`
	Password *string  `json:"password"`
	Kiosk    *bool    `json:"kiosk"` // a screen on the wall: viewer accounts only (SPEC M16.10)
}

// kioskRole: a kiosk session lasts long and is bound to one address, which
// only a read-only account may have.
func kioskRole(role string, kiosk bool) error {
	if kiosk && role != "viewer" {
		return bad("kiosk: viewer accounts only")
	}
	return nil
}

// checkScope validates role and scope together.
func checkScope(ctx context.Context, tx *sql.Tx, role string, allSites bool, ids []int64) error {
	if !ValidRole(role) {
		return bad("role must be viewer, operator, admin or superadmin")
	}
	if role == "superadmin" && !allSites {
		return bad("a superadmin always sees every site")
	}
	for _, id := range ids {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM sites WHERE id=?", id).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return bad("unknown site %d", id)
		}
	}
	return nil
}

func writeScope(ctx context.Context, tx *sql.Tx, table, col string, id int64, allSites bool, ids []int64) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE "+col+"=?", id); err != nil {
		return err
	}
	if allSites {
		return nil
	}
	for _, sid := range ids {
		if _, err := tx.ExecContext(ctx, "INSERT INTO "+table+" ("+col+", site_id) VALUES (?,?)", id, sid); err != nil {
			return err
		}
	}
	return nil
}

func mode(allSites bool) string {
	if allSites {
		return "all"
	}
	return "sites"
}

func optText(p *string) any {
	if p == nil || strings.TrimSpace(*p) == "" {
		return nil
	}
	return strings.TrimSpace(*p)
}

// CreateUser adds an account with a temporary password: the user must choose
// their own at the first sign-in.
func (s *Service) CreateUser(ctx context.Context, in UserInput) (int64, error) {
	if in.Username == nil || !usernameRe.MatchString(*in.Username) {
		return 0, bad("username: 1-64 letters, digits or . _ @ -")
	}
	if in.Role == nil {
		return 0, bad("role required")
	}
	if in.FullName != nil && len(*in.FullName) > 100 {
		return 0, bad("fullName: at most 100 characters")
	}
	if in.Password == nil {
		return 0, bad("password required")
	}
	if msg := CheckPolicy(*in.Username, *in.Password); msg != "" {
		return 0, bad("%s", msg)
	}
	all := in.AllSites == nil || *in.AllSites
	var ids []int64
	if in.SiteIDs != nil {
		ids = *in.SiteIDs
	}
	kiosk := in.Kiosk != nil && *in.Kiosk
	if err := kioskRole(*in.Role, kiosk); err != nil {
		return 0, err
	}
	hash, err := HashPassword(*in.Password)
	if err != nil {
		return 0, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := checkScope(ctx, tx, *in.Role, all, ids); err != nil {
		return 0, err
	}
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE username=? COLLATE NOCASE", *in.Username).Scan(&n); err != nil {
		return 0, err
	}
	if n > 0 {
		// "Admin" beside "admin" is a trap for whoever reads the list, and the
		// two would share the count of failed sign-ins (S4)
		return 0, &InputError{ErrConflict, fmt.Sprintf("user %q already exists", *in.Username)}
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO users (username, password_hash, role, full_name, scope_mode, must_change_password, kiosk)
		VALUES (?,?,?,?,?,1,?)`, *in.Username, hash, *in.Role, optText(in.FullName), mode(all), kiosk)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	if err := writeScope(ctx, tx, "user_sites", "user_id", id, all, ids); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func (s *Service) superadmins(ctx context.Context, tx *sql.Tx) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE role='superadmin'").Scan(&n)
	return n, err
}

// UpdateUser changes the full name, role and site scope. The username and
// password are not changed here. Whoever stops being a superadmin loses the API
// keys they issued, like with the account (D28): a key of theirs may do more
// than they may from now on. Their names are returned for the activity log.
func (s *Service) UpdateUser(ctx context.Context, id int64, in UserInput) ([]string, error) {
	if in.Username != nil || in.Password != nil {
		return nil, bad("username and password are not changed here (reset the password separately)")
	}
	if in.FullName != nil && len(*in.FullName) > 100 {
		return nil, bad("fullName: at most 100 characters")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var username, role, scope string
	var kiosk bool
	if err := tx.QueryRowContext(ctx, "SELECT username, role, scope_mode, kiosk FROM users WHERE id=?", id).Scan(&username, &role, &scope, &kiosk); errors.Is(err, sql.ErrNoRows) {
		return nil, &InputError{ErrNotFound, "not found"}
	} else if err != nil {
		return nil, err
	}
	newRole, all := role, scope != "sites"
	if in.Role != nil {
		newRole = *in.Role
	}
	if in.AllSites != nil {
		all = *in.AllSites
	}
	if newRole == "superadmin" {
		all = true
	}
	newKiosk := kiosk
	if in.Kiosk != nil {
		newKiosk = *in.Kiosk
	}
	if err := kioskRole(newRole, newKiosk); err != nil {
		return nil, err
	}
	ids, err := idList(ctx, tx, "SELECT site_id FROM user_sites WHERE user_id=? ORDER BY site_id", id)
	if err != nil {
		return nil, err
	}
	if in.SiteIDs != nil {
		ids = *in.SiteIDs
	}
	if err := checkScope(ctx, tx, newRole, all, ids); err != nil {
		return nil, err
	}
	var keys []string
	if role == "superadmin" && newRole != "superadmin" {
		if n, err := s.superadmins(ctx, tx); err != nil {
			return nil, err
		} else if n <= 1 {
			return nil, &InputError{ErrConflict, "the last superadmin cannot be given another role"}
		}
		if keys, err = deleteKeysOf(ctx, tx, username); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET role=?, scope_mode=?, full_name=CASE WHEN ? THEN ? ELSE full_name END,
		kiosk=?, updated_at=datetime('now') WHERE id=?`, newRole, mode(all), in.FullName != nil, optText(in.FullName), newKiosk, id); err != nil {
		return nil, err
	}
	if newKiosk != kiosk { // sessions made under the other rules end: a long one must not outlive the switch
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id=?", id); err != nil {
			return nil, err
		}
	}
	if err := writeScope(ctx, tx, "user_sites", "user_id", id, all, ids); err != nil {
		return nil, err
	}
	return keys, tx.Commit()
}

// SessionIDs lists the user's sessions (to close their live updates).
func (s *Service) SessionIDs(ctx context.Context, userID int64) ([]int64, error) {
	return idList(ctx, s.DB, "SELECT id FROM sessions WHERE user_id=? ORDER BY id", userID)
}

// SignOutUser ends every session of the user.
func (s *Service) SignOutUser(ctx context.Context, userID int64) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM sessions WHERE user_id=?", userID)
	return err
}

// ResetPassword sets a temporary password (policy checked), makes the user
// choose a new one at the next sign-in and ends their sessions (SPEC M1.5).
func (s *Service) ResetPassword(ctx context.Context, userID int64, password string) error {
	var username string
	if err := s.DB.QueryRowContext(ctx, "SELECT username FROM users WHERE id=?", userID).Scan(&username); errors.Is(err, sql.ErrNoRows) {
		return &InputError{ErrNotFound, "not found"}
	} else if err != nil {
		return err
	}
	if msg := CheckPolicy(username, password); msg != "" {
		return bad("%s", msg)
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE users SET password_hash=?, must_change_password=1, updated_at=datetime('now') WHERE id=?", hash, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id=?", userID); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteUser removes the account and its sessions.
// The API keys the user issued go too (audit D28): whoever loses the account
// must not keep a way in. Their names are returned for the activity log.
func (s *Service) DeleteUser(ctx context.Context, userID int64) ([]string, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var role, username string
	if err := tx.QueryRowContext(ctx, "SELECT role, username FROM users WHERE id=?", userID).Scan(&role, &username); errors.Is(err, sql.ErrNoRows) {
		return nil, &InputError{ErrNotFound, "not found"}
	} else if err != nil {
		return nil, err
	}
	if role == "superadmin" {
		if n, err := s.superadmins(ctx, tx); err != nil {
			return nil, err
		} else if n <= 1 {
			return nil, &InputError{ErrConflict, "the last superadmin cannot be deleted"}
		}
	}
	keys, err := deleteKeysOf(ctx, tx, username)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM users WHERE id=?", userID); err != nil {
		return nil, err
	}
	return keys, tx.Commit()
}
