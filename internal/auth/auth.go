// Package auth: users, password policy and hashing, server-side sessions
// (REVIEW SEC-2), login throttling (SEC-3) and the access rules (authz.go).
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalid = errors.New("invalid credentials")
	// ErrNoUser: ErrInvalid for a name no account has; only for the activity
	// log (queue 32): the client gets the same answer either way.
	ErrNoUser    = fmt.Errorf("%w: no such user", ErrInvalid)
	ErrPolicy    = errors.New("password policy")
	ErrThrottled = errors.New("too many failed sign-ins")
)

type User struct {
	ID                 int64   `json:"id"`
	Username           string  `json:"username"`
	Role               string  `json:"role"`
	FullName           *string `json:"fullName"`
	MustChangePassword bool    `json:"mustChangePassword"`
	Kiosk              bool    `json:"kiosk"`              // a screen on the wall (SPEC M16.10): viewer, long sessions bound to an address
	AllSites           bool    `json:"-"`                  // scope_mode 'all'
	SiteScope          []int64 `json:"-"`                  // sites of scope_mode 'sites' (may be empty: sees no site)
	APIKeyID           int64   `json:"apiKeyId,omitempty"` // set when the request carries an API key (ID is then 0)
}

type Service struct {
	DB         *sql.DB
	AccessTTL  time.Duration
	RefreshTTL time.Duration
	TTL        func() (access, refresh time.Duration) // when set, read at every sign-in/refresh (Settings page)
	KioskTTL   func() time.Duration                   // a kiosk session's lifetime (SPEC M16.10); nil: as any other
	Throttle   *Throttle
	Box        Crypter // encrypts 2FA secrets
	DeviceKey  []byte  // signs device cookies (A10, device.go); none: no device cookies
}

// BcryptCost for new hashes (REVIEW SEC-4); older hashes are upgraded on the
// next successful sign-in. Go runs each comparison on its own goroutine, so a
// login flood does not stall polling or the UI.
const BcryptCost = 12

// MinPassword / MaxPassword: the policy for every password a person chooses
// (API and CLI alike).
const (
	MinPassword = 10
	MaxPassword = 128
)

// A fixed hash compared against when the user does not exist, so an unknown
// name costs the same time as a wrong password (REVIEW SEC-3).
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy-password-for-timing"), BcryptCost)

// bcrypt takes 72 bytes - 36 Cyrillic letters - and Go's refuses more, while
// the policy promises 128 characters (audit D23: such a password was a server
// error). One that fills them or is longer is hashed as its digest, and its
// hash says so: a plain hash that a long password fits is one of v0.2.0.
const (
	bcryptBytes = 72
	longHash    = "hmac-sha256+" // + the bcrypt hash of the digest
)

// digest of a long password: 43 characters without a zero byte. Keyed, so a
// plain SHA-256 of the same password leaked elsewhere is of no use.
func digest(pw string) []byte {
	m := hmac.New(sha256.New, []byte("mayak long password"))
	m.Write([]byte(pw))
	return []byte(base64.RawStdEncoding.EncodeToString(m.Sum(nil)))
}

func HashPassword(pw string) (string, error) {
	if len(pw) >= bcryptBytes {
		h, err := bcrypt.GenerateFromPassword(digest(pw), BcryptCost)
		return longHash + string(h), err
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), BcryptCost)
	return string(h), err
}

// SamePassword: hash was made of pw. Always one bcrypt comparison, whatever
// the hash and the password (REVIEW SEC-3).
func SamePassword(hash, pw string) bool {
	if h, long := strings.CutPrefix(hash, longHash); long {
		return bcrypt.CompareHashAndPassword([]byte(h), digest(pw)) == nil
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

// outdated: the hash is weaker than a new one of the same password would be -
// a lower cost, or (adopted from v0.2.0, which cut a password at 72 bytes)
// only the start of a long one.
func outdated(hash, pw string) bool {
	h, long := strings.CutPrefix(hash, longHash)
	cost, err := bcrypt.Cost([]byte(h))
	return (err == nil && cost < BcryptCost) || (!long && len(pw) >= bcryptBytes)
}

// CheckPolicy returns a message for the user, or "" when the password is acceptable.
func CheckPolicy(username, pw string) string {
	n := utf8.RuneCountInString(pw)
	switch {
	case n < MinPassword:
		return "password must be at least 10 characters"
	case n > MaxPassword:
		return "password must be at most 128 characters"
	case strings.EqualFold(pw, username) || strings.EqualFold(pw, "admin") || strings.EqualFold(pw, "password"):
		return "password is too easy to guess"
	case oneRune(pw):
		return "password must not repeat one character"
	}
	return ""
}

func oneRune(s string) bool {
	first, _ := utf8.DecodeRuneInString(s)
	for _, r := range s {
		if r != first {
			return false
		}
	}
	return true
}

// CheckPassword verifies credentials. Wrong password and unknown user cost the
// same time and give the same error.
func (s *Service) CheckPassword(ctx context.Context, username, password string) (*User, error) {
	var id int64
	var hash string
	err := s.DB.QueryRowContext(ctx, "SELECT id, password_hash FROM users WHERE username=?", username).Scan(&id, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return nil, ErrNoUser
	}
	if err != nil {
		return nil, err
	}
	if !SamePassword(hash, password) {
		return nil, ErrInvalid
	}
	if outdated(hash, password) {
		if h, err := HashPassword(password); err == nil {
			s.DB.ExecContext(ctx, "UPDATE users SET password_hash=? WHERE id=?", h, id)
		}
	}
	return s.UserByID(ctx, id)
}

// UserByID loads the user and its site scope. Scope is explicit
// (users.scope_mode): a scoped user whose last site is deleted sees nothing,
// not everything (REVIEW SEC-13).
func (s *Service) UserByID(ctx context.Context, id int64) (*User, error) {
	var u User
	var mode string
	err := s.DB.QueryRowContext(ctx,
		"SELECT id, username, role, full_name, scope_mode, must_change_password, kiosk FROM users WHERE id=?", id).
		Scan(&u.ID, &u.Username, &u.Role, &u.FullName, &mode, &u.MustChangePassword, &u.Kiosk)
	if err != nil {
		return nil, err
	}
	u.AllSites = mode != "sites"
	if u.Role != "superadmin" && !u.AllSites {
		u.SiteScope = []int64{}
		rows, err := s.DB.QueryContext(ctx, "SELECT site_id FROM user_sites WHERE user_id=? ORDER BY site_id", id)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var sid int64
			if err := rows.Scan(&sid); err != nil {
				return nil, err
			}
			u.SiteScope = append(u.SiteScope, sid)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return &u, nil
}

// ChangePassword checks the current password and the policy, stores the new
// hash, clears the forced-change flag and signs the user out everywhere
// (SPEC M1.5, REVIEW SEC-2).
func (s *Service) ChangePassword(ctx context.Context, u *User, current, next string) error {
	var hash string
	if err := s.DB.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE id=?", u.ID).Scan(&hash); err != nil {
		return err
	}
	if !SamePassword(hash, current) {
		return ErrInvalid
	}
	if msg := CheckPolicy(u.Username, next); msg != "" {
		return &PolicyError{msg}
	}
	if current == next {
		return &PolicyError{"the new password must differ from the current one"}
	}
	newHash, err := HashPassword(next)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE users SET password_hash=?, must_change_password=0, updated_at=datetime('now') WHERE id=?", newHash, u.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id=?", u.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// PolicyError carries the policy message for the user.
type PolicyError struct{ Msg string }

func (e *PolicyError) Error() string { return e.Msg }
func (e *PolicyError) Unwrap() error { return ErrPolicy }
