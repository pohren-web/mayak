package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestExpiredAndRevokedKeysAreRefused(t *testing.T) {
	s, _ := service(t)
	ctx := context.Background()
	name, role, days := "ci", "viewer", 1
	key, id, err := s.CreateAPIKey(ctx, KeyInput{Name: &name, Role: &role, ExpiresInDays: &days}, "root")
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.AuthenticateKey(ctx, key, "10.0.0.1")
	if err != nil || u.Username != "key:ci" || u.Role != "viewer" || u.APIKeyID != id || !u.AllSites {
		t.Fatalf("fresh key: %+v %v", u, err)
	}
	var usedIP string
	s.DB.QueryRow("SELECT last_used_ip FROM api_keys WHERE id=?", id).Scan(&usedIP)
	if usedIP != "10.0.0.1" {
		t.Fatalf("last use not recorded: %q", usedIP)
	}

	s.DB.Exec("UPDATE api_keys SET expires_at=? WHERE id=?", time.Now().Add(-time.Minute).UnixMilli(), id)
	if _, err := s.AuthenticateKey(ctx, key, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expired key accepted: %v", err)
	}
	if _, err := s.DeleteAPIKey(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateKey(ctx, key, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked key accepted: %v", err)
	}
	if _, err := s.AuthenticateKey(ctx, "mka_session-token-not-a-key", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a session token passed as a key: %v", err)
	}
}
