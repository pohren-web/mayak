package auth

// Passkeys (WebAuthn, SPEC M1.8): the records. The ceremonies (options,
// signatures) are checked in internal/api with github.com/go-webauthn.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Passkey as the account's owner and a superadmin see it.
type Passkey struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	RPID         string `json:"rpId"` // the host name it works at
	CreatedAt    int64  `json:"createdAt"`
	LastUsedAt   *int64 `json:"lastUsedAt"`
	CloneWarning bool   `json:"cloneWarning"` // refused: its counter went back (a copy of the key may exist)
}

// MaxPasskeys of one account.
const MaxPasskeys = 20

var ErrTooManyPasskeys = errors.New("an account has at most 20 passkeys")

// PasskeyUser is an account as go-webauthn wants it: its handle and the
// passkeys of one host.
type PasskeyUser struct {
	ID          int64
	Name        string
	Handle      []byte
	Credentials []webauthn.Credential
}

func (u *PasskeyUser) WebAuthnID() []byte                         { return u.Handle }
func (u *PasskeyUser) WebAuthnName() string                       { return u.Name }
func (u *PasskeyUser) WebAuthnDisplayName() string                { return u.Name }
func (u *PasskeyUser) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// Passkeys of an account, the newest first.
func (s *Service) Passkeys(ctx context.Context, userID int64) ([]Passkey, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, rp_id, created_at, last_used_at, clone_warning
		FROM passkeys WHERE user_id = ? ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Passkey{}
	for rows.Next() {
		var p Passkey
		if err := rows.Scan(&p.ID, &p.Name, &p.RPID, &p.CreatedAt, &p.LastUsedAt, &p.CloneWarning); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// HasPasskey: the account has a passkey (then a password alone is not
// enough to sign in: a second step follows, like with TOTP). An error is not
// "no" (audit D13).
func (s *Service) HasPasskey(ctx context.Context, userID int64) (bool, error) {
	var n int
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM passkeys WHERE user_id = ?", userID).Scan(&n); err != nil {
		return false, fmt.Errorf("passkeys not read: %w", err)
	}
	return n > 0, nil
}

// PasskeyUser loads an account with its passkeys of one host; create makes
// its handle if it has none yet (a first passkey).
func (s *Service) PasskeyUser(ctx context.Context, userID int64, rpID string, create bool) (*PasskeyUser, error) {
	u := &PasskeyUser{ID: userID}
	if err := s.DB.QueryRowContext(ctx, "SELECT username, webauthn_id FROM users WHERE id = ?", userID).Scan(&u.Name, &u.Handle); err != nil {
		return nil, err
	}
	if len(u.Handle) == 0 && create {
		h := make([]byte, 32)
		rand.Read(h)
		if _, err := s.DB.ExecContext(ctx, "UPDATE users SET webauthn_id = ? WHERE id = ? AND webauthn_id IS NULL", h, userID); err != nil {
			return nil, err
		}
		if err := s.DB.QueryRowContext(ctx, "SELECT webauthn_id FROM users WHERE id = ?", userID).Scan(&u.Handle); err != nil {
			return nil, err
		}
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT credential FROM passkeys WHERE user_id = ? AND rp_id = ? AND clone_warning = 0", userID, rpID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var c webauthn.Credential
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return nil, err
		}
		u.Credentials = append(u.Credentials, c)
	}
	return u, rows.Err()
}

// PasskeyOwner: the account a passkey of this host with this handle belongs
// to (a sign-in without a name); sql.ErrNoRows when there is none.
func (s *Service) PasskeyOwner(ctx context.Context, credentialID, handle []byte, rpID string) (int64, error) {
	var id int64
	err := s.DB.QueryRowContext(ctx, `SELECT p.user_id FROM passkeys p JOIN users u ON u.id = p.user_id
		WHERE p.credential_id = ? AND p.rp_id = ? AND u.webauthn_id = ?`, credentialID, rpID, handle).Scan(&id)
	return id, err
}

// AddPasskey stores a new passkey and ends every session of the account
// (like turning on two-factor sign-in).
func (s *Service) AddPasskey(ctx context.Context, userID int64, name, rpID string, c *webauthn.Credential) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM passkeys WHERE user_id = ?", userID).Scan(&n); err != nil {
		return err
	}
	if n >= MaxPasskeys {
		return ErrTooManyPasskeys
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO passkeys (user_id, name, rp_id, credential_id, credential, created_at) VALUES (?,?,?,?,?,?)`,
		userID, name, rpID, c.ID, string(raw), time.Now().UnixMilli()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID); err != nil {
		return err
	}
	return tx.Commit()
}

// UsePasskey records a sign-in: the new counter, the time. A counter that
// went back marks the passkey, which is refused from then on.
func (s *Service) UsePasskey(ctx context.Context, c *webauthn.Credential, clone bool) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if clone {
		_, err = s.DB.ExecContext(ctx, "UPDATE passkeys SET clone_warning = 1 WHERE credential_id = ?", c.ID)
		return err
	}
	_, err = s.DB.ExecContext(ctx, "UPDATE passkeys SET credential = ?, last_used_at = ? WHERE credential_id = ?", string(raw), time.Now().UnixMilli(), c.ID)
	return err
}

// DeletePasskey removes one passkey of the account and ends its sessions;
// false when it has none with that id.
func (s *Service) DeletePasskey(ctx context.Context, userID, id int64) (string, bool, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	var name string
	err = tx.QueryRowContext(ctx, "DELETE FROM passkeys WHERE id = ? AND user_id = ? RETURNING name", id, userID).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID); err != nil {
		return "", false, err
	}
	return name, true, tx.Commit()
}
