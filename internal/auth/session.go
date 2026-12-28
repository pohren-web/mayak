package auth

// Server-side sessions (REVIEW SEC-2). A session holds an access token
// (short-lived, sent as `Authorization: Bearer`) and a refresh token
// (long-lived; in an HttpOnly cookie for the browser, in the JSON body for API
// clients). Both are random and stored only as SHA-256 hashes. Every refresh
// rotates both; presenting a refresh token that was already rotated out means
// it was copied, and the whole session is revoked. The tabs of a browser share
// the refresh token and hold an access token each (audit D24).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

const (
	accessPrefix  = "mka_"
	refreshPrefix = "mkr_"
	// rotationGrace: a second refresh with the previous token this soon after a
	// rotation is a race between browser tabs, not theft (cookie mode only).
	rotationGrace = 30 * time.Second
)

type Session struct {
	ID     int64
	UserID int64
	// Kiosk (SPEC M16.10): a long session that holds only from IP, the
	// address it signed in from; the API ends it when a request comes from
	// another one
	Kiosk bool
	IP    string
}

type Tokens struct {
	Access, Refresh               string
	AccessExpires, RefreshExpires time.Time
}

func newToken(prefix string) (token, hash string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	token = prefix + base64.RawURLEncoding.EncodeToString(b)
	return token, hashToken(token)
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func (s *Service) issue(kiosk bool) (Tokens, string, string) {
	now := time.Now()
	access, ah := newToken(accessPrefix)
	refresh, rh := newToken(refreshPrefix)
	accessTTL, refreshTTL := s.AccessTTL, s.RefreshTTL
	if s.TTL != nil {
		accessTTL, refreshTTL = s.TTL()
	}
	if kiosk && s.KioskTTL != nil {
		refreshTTL = s.KioskTTL()
	}
	return Tokens{Access: access, Refresh: refresh, AccessExpires: now.Add(accessTTL), RefreshExpires: now.Add(refreshTTL)}, ah, rh
}

// NewSession signs a user in.
func (s *Service) NewSession(ctx context.Context, userID int64, ip, userAgent string) (Tokens, *Session, error) {
	var kiosk bool // a kiosk account's sessions are kiosk sessions (SPEC M16.10)
	if err := s.DB.QueryRowContext(ctx, "SELECT kiosk FROM users WHERE id=?", userID).Scan(&kiosk); err != nil {
		return Tokens{}, nil, err
	}
	t, ah, rh := s.issue(kiosk)
	now := ms(time.Now())
	if len(userAgent) > 300 {
		userAgent = userAgent[:300]
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Tokens{}, nil, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO sessions (user_id, access_hash, refresh_hash, access_expires, refresh_expires,
		rotated_at, created_at, last_used_at, ip, user_agent, kiosk) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		userID, ah, rh, ms(t.AccessExpires), ms(t.RefreshExpires), now, now, now, ip, userAgent, kiosk)
	if err != nil {
		return Tokens{}, nil, err
	}
	id, _ := res.LastInsertId()
	if err := addAccess(ctx, tx, id, ah, t.AccessExpires, false); err != nil {
		return Tokens{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return Tokens{}, nil, err
	}
	return t, &Session{ID: id, UserID: userID, Kiosk: kiosk, IP: ip}, nil
}

// tabTokens: how many access tokens one session holds at once - one for each
// open browser tab (audit D24). The oldest gives way: that tab refreshes.
const tabTokens = 20

// addAccess stores a new access token of a session. others: the tokens it has
// stay valid (another tab holds them); otherwise the new one replaces them.
func addAccess(ctx context.Context, tx *sql.Tx, session int64, hash string, expires time.Time, others bool) error {
	drop, args := "DELETE FROM session_access WHERE session_id=?", []any{session}
	if others {
		drop += ` AND (expires <= ? OR access_hash NOT IN
			(SELECT access_hash FROM session_access WHERE session_id=? ORDER BY expires DESC LIMIT ?))`
		args = append(args, ms(time.Now()), session, tabTokens-1)
	}
	if _, err := tx.ExecContext(ctx, drop, args...); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO session_access (access_hash, session_id, expires) VALUES (?,?,?)", hash, session, ms(expires))
	return err
}

// Authenticate resolves a live access token to its user and session.
func (s *Service) Authenticate(ctx context.Context, accessToken string) (*User, *Session, error) {
	if len(accessToken) < len(accessPrefix)+10 || accessToken[:len(accessPrefix)] != accessPrefix {
		return nil, nil, ErrInvalid
	}
	var sess Session
	var lastUsed int64
	now := time.Now()
	err := s.DB.QueryRowContext(ctx, `SELECT s.id, s.user_id, s.last_used_at, s.kiosk, COALESCE(s.ip, '')
		FROM session_access a JOIN sessions s ON s.id = a.session_id WHERE a.access_hash=? AND a.expires > ?`,
		hashToken(accessToken), ms(now)).Scan(&sess.ID, &sess.UserID, &lastUsed, &sess.Kiosk, &sess.IP)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrInvalid
	}
	if err != nil {
		return nil, nil, err
	}
	if ms(now)-lastUsed > 60_000 { // coarse, to keep writes rare
		s.DB.ExecContext(ctx, "UPDATE sessions SET last_used_at=? WHERE id=?", ms(now), sess.ID)
	}
	u, err := s.sessionUser(ctx, sess.UserID)
	if err != nil {
		return nil, nil, err
	}
	return u, &sess, nil
}

// sessionUser: the user of a session; ErrInvalid when the account is gone,
// any other error as it is - a busy database signs nobody out (audit D25).
func (s *Service) sessionUser(ctx context.Context, id int64) (*User, error) {
	u, err := s.UserByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalid
	}
	return u, err
}

// ErrRefreshRace: a refresh token rotated out moments ago arrived again; the
// caller may answer with a new access token only.
var ErrRefreshRace = errors.New("refresh token already rotated moments ago")

// ErrReused: a refresh token rotated out earlier arrived again - it was
// copied. The session is over; Refresh still names its user and session.
var ErrReused = fmt.Errorf("refresh token used twice: %w", ErrInvalid)

// Refresh rotates the session's tokens. A rotated-out token presented again,
// however long ago it was rotated (audit D27), revokes the session (outside
// the browser-tab grace period). tabs: the refresh comes from a browser, whose
// tabs share the session: the access tokens of the others stay valid.
func (s *Service) Refresh(ctx context.Context, refreshToken string, tabs bool) (Tokens, *User, *Session, error) {
	if len(refreshToken) < len(refreshPrefix)+10 || refreshToken[:len(refreshPrefix)] != refreshPrefix {
		return Tokens{}, nil, nil, ErrInvalid
	}
	h := hashToken(refreshToken)
	// one transaction: two refreshes with the same token come one after the
	// other, the second one finds the token rotated out
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Tokens{}, nil, nil, err
	}
	defer tx.Rollback()
	now := time.Now()
	var sess Session
	var refreshExpires int64
	err = tx.QueryRowContext(ctx, "SELECT id, user_id, kiosk, COALESCE(ip, ''), refresh_expires FROM sessions WHERE refresh_hash=? AND refresh_expires > ?", h, ms(now)).
		Scan(&sess.ID, &sess.UserID, &sess.Kiosk, &sess.IP, &refreshExpires)
	if errors.Is(err, sql.ErrNoRows) {
		return s.usedAgain(ctx, tx, h, now, tabs)
	}
	if err != nil {
		return Tokens{}, nil, nil, err
	}
	u, err := s.sessionUser(ctx, sess.UserID)
	if err != nil {
		return Tokens{}, nil, nil, err
	}
	t, ah, rh := s.issue(sess.Kiosk)
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET access_hash=?, refresh_hash=?, prev_refresh_hash=?, access_expires=?,
		refresh_expires=?, rotated_at=?, last_used_at=? WHERE id=?`,
		ah, rh, h, ms(t.AccessExpires), ms(t.RefreshExpires), ms(now), ms(now), sess.ID); err != nil {
		return Tokens{}, nil, nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM session_refresh_used WHERE session_id=? AND expires <= ?", sess.ID, ms(now)); err != nil {
		return Tokens{}, nil, nil, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO session_refresh_used (refresh_hash, session_id, rotated_at, expires) VALUES (?,?,?,?)",
		h, sess.ID, ms(now), refreshExpires); err != nil {
		return Tokens{}, nil, nil, err
	}
	if err := addAccess(ctx, tx, sess.ID, ah, t.AccessExpires, tabs); err != nil {
		return Tokens{}, nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return Tokens{}, nil, nil, err
	}
	return t, u, &sess, nil
}

// usedAgain: the token is not the current one of any session. Rotated out
// moments ago and from a browser: another tab was first, an access token of
// its own is the answer. Rotated out earlier: the session ends.
func (s *Service) usedAgain(ctx context.Context, tx *sql.Tx, h string, now time.Time, tabs bool) (Tokens, *User, *Session, error) {
	var sess Session
	var rotated int64
	err := tx.QueryRowContext(ctx, `SELECT s.id, s.user_id, r.rotated_at, s.kiosk, COALESCE(s.ip, '')
		FROM session_refresh_used r JOIN sessions s ON s.id = r.session_id WHERE r.refresh_hash=? AND r.expires > ?`, h, ms(now)).
		Scan(&sess.ID, &sess.UserID, &rotated, &sess.Kiosk, &sess.IP)
	if errors.Is(err, sql.ErrNoRows) {
		return Tokens{}, nil, nil, ErrInvalid
	}
	if err != nil {
		return Tokens{}, nil, nil, err
	}
	u, err := s.sessionUser(ctx, sess.UserID)
	if err != nil {
		return Tokens{}, nil, nil, err
	}
	if tabs && now.Sub(time.UnixMilli(rotated)) < rotationGrace {
		t, ah, _ := s.issue(sess.Kiosk)
		if _, err := tx.ExecContext(ctx, "UPDATE sessions SET last_used_at=? WHERE id=?", ms(now), sess.ID); err != nil {
			return Tokens{}, nil, nil, err
		}
		if err := addAccess(ctx, tx, sess.ID, ah, t.AccessExpires, true); err != nil {
			return Tokens{}, nil, nil, err
		}
		if err := tx.Commit(); err != nil {
			return Tokens{}, nil, nil, err
		}
		t.Refresh = ""
		return t, u, &sess, ErrRefreshRace
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE id=?", sess.ID); err != nil {
		return Tokens{}, nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return Tokens{}, nil, nil, err
	}
	return Tokens{}, u, &sess, ErrReused
}

func (s *Service) RevokeSession(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM sessions WHERE id=?", id)
	return err
}

// SessionAlive: not revoked and the refresh token not expired (long-lived
// connections such as the WebSocket re-check this).
func (s *Service) SessionAlive(ctx context.Context, id int64) bool {
	var n int
	s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE id=? AND refresh_expires > ?", id, ms(time.Now())).Scan(&n)
	return n > 0
}

// PruneSessions deletes expired sessions.
func (s *Service) PruneSessions(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM sessions WHERE refresh_expires <= ?", ms(time.Now()))
	return err
}
