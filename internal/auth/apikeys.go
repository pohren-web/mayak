package auth

// API keys (SPEC M1.9): issued by a superadmin, role at most admin, their own
// site scope, optional expiry, shown once (only the SHA-256 is stored),
// revocable. Sent as `X-API-Key: mkk_...` or `Authorization: Bearer mkk_...`.
// A request with a key acts as a user named "key:<name>" with the key's role
// and scope.

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// KeyPrefix starts every API key (sessions use mka_/mkr_).
const KeyPrefix = "mkk_"

type APIKey struct {
	ID        int64   `json:"id"`
	Name      string  `json:"name"`
	Prefix    string  `json:"prefix"` // "mkk_AbCd1234…" — enough to recognise it
	Role      string  `json:"role"`
	AllSites  bool    `json:"allSites"`
	SiteIDs   []int64 `json:"siteIds"`
	CreatedBy *string `json:"createdBy"`
	// CreatorGone: that account no longer exists (since 0.7.43 its keys go
	// with it; these are older)
	CreatorGone bool    `json:"creatorGone"`
	CreatedAt   int64   `json:"createdAt"`
	ExpiresAt   *int64  `json:"expiresAt"`
	LastUsedAt  *int64  `json:"lastUsedAt"`
	LastUsedIP  *string `json:"lastUsedIp"`
}

type KeyInput struct {
	Name          *string  `json:"name"`
	Role          *string  `json:"role"`
	AllSites      *bool    `json:"allSites"`
	SiteIDs       *[]int64 `json:"siteIds"`
	ExpiresInDays *int     `json:"expiresInDays"` // absent/null = never
}

// CreateAPIKey returns the key itself — the only time it is available.
func (s *Service) CreateAPIKey(ctx context.Context, in KeyInput, createdBy string) (string, int64, error) {
	if in.Name == nil || strings.TrimSpace(*in.Name) == "" || len(*in.Name) > 64 {
		return "", 0, bad("name: 1-64 characters")
	}
	if in.Role == nil || !ValidRole(*in.Role) || *in.Role == "superadmin" {
		return "", 0, bad("role must be viewer, operator or admin (a key is never superadmin)")
	}
	var expires any
	if in.ExpiresInDays != nil {
		if *in.ExpiresInDays < 1 || *in.ExpiresInDays > 3650 {
			return "", 0, bad("expiresInDays: 1-3650, or null for no expiry")
		}
		expires = time.Now().Add(time.Duration(*in.ExpiresInDays) * 24 * time.Hour).UnixMilli()
	}
	all := in.AllSites == nil || *in.AllSites
	var ids []int64
	if in.SiteIDs != nil {
		ids = *in.SiteIDs
	}
	token, hash := newToken(KeyPrefix)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", 0, err
	}
	defer tx.Rollback()
	if err := checkScope(ctx, tx, *in.Role, all, ids); err != nil {
		return "", 0, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO api_keys (name, key_hash, prefix, role, scope_mode, created_by, created_at, expires_at)
		VALUES (?,?,?,?,?,?,?,?)`, strings.TrimSpace(*in.Name), hash, token[:len(KeyPrefix)+8], *in.Role, mode(all), createdBy,
		time.Now().UnixMilli(), expires)
	if err != nil {
		return "", 0, err
	}
	id, _ := res.LastInsertId()
	if err := writeScope(ctx, tx, "api_key_sites", "key_id", id, all, ids); err != nil {
		return "", 0, err
	}
	return token, id, tx.Commit()
}

func (s *Service) ListAPIKeys(ctx context.Context) ([]APIKey, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, prefix, role, scope_mode, created_by, created_at, expires_at, last_used_at, last_used_ip,
		created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.username = api_keys.created_by COLLATE NOCASE)
		FROM api_keys ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	out := []APIKey{}
	for rows.Next() {
		var k APIKey
		var m string
		if err := rows.Scan(&k.ID, &k.Name, &k.Prefix, &k.Role, &m, &k.CreatedBy, &k.CreatedAt, &k.ExpiresAt, &k.LastUsedAt, &k.LastUsedIP, &k.CreatorGone); err != nil {
			rows.Close()
			return nil, err
		}
		k.AllSites, k.SiteIDs = m != "sites", []int64{}
		out = append(out, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if !out[i].AllSites {
			if out[i].SiteIDs, err = idList(ctx, s.DB, "SELECT site_id FROM api_key_sites WHERE key_id=? ORDER BY site_id", out[i].ID); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// DeleteAPIKey revokes a key; returns its name for the activity log.
func (s *Service) DeleteAPIKey(ctx context.Context, id int64) (string, error) {
	var name string
	if err := s.DB.QueryRowContext(ctx, "SELECT name FROM api_keys WHERE id=?", id).Scan(&name); errors.Is(err, sql.ErrNoRows) {
		return "", &InputError{ErrNotFound, "not found"}
	} else if err != nil {
		return "", err
	}
	_, err := s.DB.ExecContext(ctx, "DELETE FROM api_keys WHERE id=?", id)
	return name, err
}

// AuthenticateKey resolves a key to the user it acts as. Unknown, revoked
// and expired keys are ErrInvalid. The last use is recorded at most once a
// minute.
func (s *Service) AuthenticateKey(ctx context.Context, token, ip string) (*User, error) {
	if !strings.HasPrefix(token, KeyPrefix) {
		return nil, ErrInvalid
	}
	var id int64
	var name, role, m string
	var expires sql.NullInt64
	err := s.DB.QueryRowContext(ctx, "SELECT id, name, role, scope_mode, expires_at FROM api_keys WHERE key_hash=?", hashToken(token)).
		Scan(&id, &name, &role, &m, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	if expires.Valid && expires.Int64 <= now {
		return nil, ErrInvalid
	}
	u := &User{Username: "key:" + name, Role: role, AllSites: m != "sites", APIKeyID: id}
	if !u.AllSites {
		if u.SiteScope, err = idList(ctx, s.DB, "SELECT site_id FROM api_key_sites WHERE key_id=? ORDER BY site_id", id); err != nil {
			return nil, err
		}
	}
	s.DB.ExecContext(ctx, "UPDATE api_keys SET last_used_at=?, last_used_ip=? WHERE id=? AND (last_used_at IS NULL OR last_used_at < ?)",
		now, ip, id, now-60_000)
	return u, nil
}

// deleteKeysOf revokes every key a user issued; returns their names. Not those
// of an account whose name differs in case only (possible up to 0.7.74).
func deleteKeysOf(ctx context.Context, tx *sql.Tx, username string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `DELETE FROM api_keys WHERE created_by = ? COLLATE NOCASE
		AND (created_by = ? OR NOT EXISTS (SELECT 1 FROM users u WHERE u.username = api_keys.created_by)) RETURNING name`, username, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	return names, rows.Err()
}
