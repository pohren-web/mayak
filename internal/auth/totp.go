package auth

// Two-factor sign-in with TOTP (SPEC M1.7): RFC 6238 (HMAC-SHA1, 30 s,
// 6 digits), opt-in per user, 8 single-use backup codes stored as hashes,
// a code accepted once (no replay), enabling/disabling ends every session,
// a superadmin can reset it.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Crypter encrypts secrets at rest (internal/secret.Box).
type Crypter interface {
	Encrypt(string) (string, error)
	Decrypt(string) (string, error)
}

var ErrBadCode = errors.New("wrong or used code")

const (
	totpStep   = 30 * time.Second
	totpDigits = 6
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// totpCode computes the code of one time step.
func totpCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 0x0f
	v := binary.BigEndian.Uint32(h[o:o+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, v%1000000)
}

// matchStep returns the time step (now ±1, for clock drift) whose code is
// code, or 0.
func matchStep(secret []byte, code string, now time.Time) int64 {
	cur := now.Unix() / int64(totpStep/time.Second)
	for _, s := range []int64{cur, cur - 1, cur + 1} {
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, s)), []byte(code)) == 1 {
			return s
		}
	}
	return 0
}

func cleanCode(c string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(c)))
}

// TOTPSetup is what the user scans or types into the authenticator app.
type TOTPSetup struct {
	Secret string `json:"secret"` // base32
	URI    string `json:"uri"`    // otpauth://totp/...
}

// SetupTOTP makes a new secret, pending until confirmed with a code.
func (s *Service) SetupTOTP(ctx context.Context, u *User, issuer string) (TOTPSetup, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return TOTPSetup{}, err
	}
	enc, err := s.Box.Encrypt(b32.EncodeToString(raw))
	if err != nil {
		return TOTPSetup{}, err
	}
	if _, err := s.DB.ExecContext(ctx, "UPDATE users SET totp_pending=? WHERE id=?", enc, u.ID); err != nil {
		return TOTPSetup{}, err
	}
	secret := b32.EncodeToString(raw)
	label := url.PathEscape(issuer + ":" + u.Username)
	uri := fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30", label, secret, url.QueryEscape(issuer))
	return TOTPSetup{Secret: secret, URI: uri}, nil
}

func (s *Service) secret(ctx context.Context, userID int64, col string) ([]byte, error) {
	var enc sql.NullString
	if err := s.DB.QueryRowContext(ctx, "SELECT "+col+" FROM users WHERE id=?", userID).Scan(&enc); err != nil {
		return nil, err
	}
	if !enc.Valid {
		return nil, nil
	}
	plain, err := s.Box.Decrypt(enc.String)
	if err != nil {
		return nil, fmt.Errorf("2FA secret cannot be decrypted: %w", err)
	}
	return b32.DecodeString(plain)
}

// EnableTOTP confirms the pending secret with a code from the app and
// returns 8 backup codes (shown once). Every session of the user ends.
func (s *Service) EnableTOTP(ctx context.Context, u *User, code string) ([]string, error) {
	sec, err := s.secret(ctx, u.ID, "totp_pending")
	if err != nil {
		return nil, err
	}
	if sec == nil {
		return nil, &InputError{ErrConflict, "start the setup first"}
	}
	step := matchStep(sec, cleanCode(code), time.Now())
	if step == 0 {
		return nil, ErrBadCode
	}
	codes := make([]string, 8)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE users SET totp_secret=totp_pending, totp_pending=NULL, totp_last_step=? WHERE id=?", step, u.ID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM user_backup_codes WHERE user_id=?", u.ID); err != nil {
		return nil, err
	}
	for i := range codes {
		b := make([]byte, 5)
		rand.Read(b)
		c := strings.ToLower(b32.EncodeToString(b)) // 8 characters
		codes[i] = c[:4] + "-" + c[4:]
		if _, err := tx.ExecContext(ctx, "INSERT INTO user_backup_codes (user_id, code_hash) VALUES (?,?)", u.ID, hashToken(cleanCode(c))); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id=?", u.ID); err != nil {
		return nil, err
	}
	return codes, tx.Commit()
}

// HasTOTP: the user signs in with a second factor. An error is not "no": a
// sign-in must not go on without the second step because the database did
// not answer (audit D13).
func (s *Service) HasTOTP(ctx context.Context, userID int64) (bool, error) {
	var n int
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE id=? AND totp_secret IS NOT NULL", userID).Scan(&n); err != nil {
		return false, fmt.Errorf("second factor not read: %w", err)
	}
	return n > 0, nil
}

// CheckSecondFactor accepts a current code from the app (once) or an unused
// backup code (then gone).
func (s *Service) CheckSecondFactor(ctx context.Context, userID int64, code string) error {
	c := cleanCode(code)
	if len(c) == totpDigits {
		sec, err := s.secret(ctx, userID, "totp_secret")
		if err != nil || sec == nil {
			return ErrBadCode
		}
		step := matchStep(sec, c, time.Now())
		if step == 0 {
			return ErrBadCode
		}
		// accept each time step once (a code seen on the wire is not reusable)
		res, err := s.DB.ExecContext(ctx, "UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step < ?", step, userID, step)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrBadCode
		}
		return nil
	}
	res, err := s.DB.ExecContext(ctx, "DELETE FROM user_backup_codes WHERE user_id=? AND code_hash=?", userID, hashToken(c))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrBadCode
	}
	return nil
}

// BackupCodesLeft: unused backup codes.
func (s *Service) BackupCodesLeft(ctx context.Context, userID int64) int {
	var n int
	s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM user_backup_codes WHERE user_id=?", userID).Scan(&n)
	return n
}

// DisableTOTP (the user: after the password and a code were checked; a
// superadmin: reset) removes the second factor and ends every session.
func (s *Service) DisableTOTP(ctx context.Context, userID int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		"UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_last_step=0 WHERE id=?",
		"DELETE FROM user_backup_codes WHERE user_id=?",
		"DELETE FROM sessions WHERE user_id=?",
	} {
		if _, err := tx.ExecContext(ctx, q, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ResetSecondFactors (a superadmin: lost phone or key; `mayak reset-admin`)
// removes TOTP, the backup codes and every passkey, and ends every session.
func (s *Service) ResetSecondFactors(ctx context.Context, userID int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		"UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_last_step=0 WHERE id=?",
		"DELETE FROM user_backup_codes WHERE user_id=?",
		"DELETE FROM passkeys WHERE user_id=?",
		"DELETE FROM sessions WHERE user_id=?",
	} {
		if _, err := tx.ExecContext(ctx, q, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
