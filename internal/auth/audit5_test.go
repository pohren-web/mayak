package auth

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// Audit D24: each tab of a browser keeps its own access token.
func TestTabsKeepTheirAccessTokens(t *testing.T) {
	s, uid := service(t)
	ctx := context.Background()
	tok, _, _ := s.NewSession(ctx, uid, "", "")
	access, refresh := []string{tok.Access}, tok.Refresh
	for i := 0; i < 3; i++ {
		next, _, _, err := s.Refresh(ctx, refresh, true)
		if err != nil {
			t.Fatal(err)
		}
		access, refresh = append(access, next.Access), next.Refresh
	}
	for i, a := range access {
		if _, _, err := s.Authenticate(ctx, a); err != nil {
			t.Errorf("the token of tab %d: %v", i, err)
		}
	}
	for i := 0; i < tabTokens+5; i++ { // bounded
		next, _, _, err := s.Refresh(ctx, refresh, true)
		if err != nil {
			t.Fatal(err)
		}
		refresh = next.Refresh
	}
	var n int
	s.DB.QueryRow("SELECT COUNT(*) FROM session_access").Scan(&n)
	if n != tabTokens {
		t.Errorf("%d tokens, want %d", n, tabTokens)
	}
	// an API client holds one token: the refresh replaces it
	last, _, sess, err := s.Refresh(ctx, refresh, false)
	if err != nil {
		t.Fatal(err)
	}
	s.DB.QueryRow("SELECT COUNT(*) FROM session_access").Scan(&n)
	if n != 1 {
		t.Errorf("%d tokens of an API client", n)
	}
	s.RevokeSession(ctx, sess.ID)
	if _, _, err := s.Authenticate(ctx, last.Access); !errors.Is(err, ErrInvalid) {
		t.Errorf("a revoked session answers: %v", err)
	}
}

// Audit D27: a refresh token two and more rotations back is a copy too.
func TestAnyOldRefreshTokenEndsTheSession(t *testing.T) {
	s, uid := service(t)
	ctx := context.Background()
	tok, sess, _ := s.NewSession(ctx, uid, "", "")
	refresh := tok.Refresh
	for i := 0; i < 3; i++ {
		next, _, _, err := s.Refresh(ctx, refresh, true)
		if err != nil {
			t.Fatal(err)
		}
		refresh = next.Refresh
	}
	// three tabs at once: the oldest token too is a race within the grace time
	if _, _, _, err := s.Refresh(ctx, tok.Refresh, true); !errors.Is(err, ErrRefreshRace) {
		t.Fatalf("within the grace time: %v", err)
	}
	s.DB.Exec("UPDATE session_refresh_used SET rotated_at = rotated_at - 60000")
	_, u, over, err := s.Refresh(ctx, tok.Refresh, true)
	if !errors.Is(err, ErrReused) || !errors.Is(err, ErrInvalid) || u == nil || u.ID != uid || over.ID != sess.ID {
		t.Fatalf("an old token: %v %v %v", err, u, over)
	}
	if s.SessionAlive(ctx, sess.ID) {
		t.Error("the session goes on")
	}
	if _, _, _, err := s.Refresh(ctx, refresh, true); !errors.Is(err, ErrInvalid) {
		t.Errorf("the newest token still works: %v", err)
	}
}

// Audit D25: an error of the database is not "signed out".
func TestDatabaseErrorIsNotAnInvalidToken(t *testing.T) {
	s, uid := service(t)
	ctx := context.Background()
	tok, _, _ := s.NewSession(ctx, uid, "", "")
	if _, err := s.DB.Exec("ALTER TABLE users RENAME TO users_away"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.Refresh(ctx, tok.Refresh, true); err == nil || errors.Is(err, ErrInvalid) {
		t.Errorf("refresh: %v", err)
	}
	if _, _, err := s.Authenticate(ctx, tok.Access); err == nil || errors.Is(err, ErrInvalid) {
		t.Errorf("authenticate: %v", err)
	}
	s.DB.Exec("ALTER TABLE users_away RENAME TO users")
	if _, _, _, err := s.Refresh(ctx, tok.Refresh, true); err != nil {
		t.Errorf("afterwards the same token goes on: %v", err)
	}
}

// Audit D26: checks going on at the same time share the limit.
func TestThrottleCountsChecksGoingOn(t *testing.T) {
	th := NewThrottle()
	var leave []func()
	for i := 0; i < 200; i++ {
		if l, blocked, _ := th.Enter("Root", "192.0.2.1", ""); !blocked {
			leave = append(leave, l)
		}
	}
	if len(leave) != th.PerUser {
		t.Fatalf("%d checks at once, want %d", len(leave), th.PerUser)
	}
	for _, l := range leave {
		l()
		l() // twice does no harm
	}
	for i := 0; i < th.PerUser; i++ { // right ones leave nothing behind
		l, blocked, _ := th.Enter("root", "192.0.2.1", "")
		if blocked {
			t.Fatal("blocked after checks that did not fail")
		}
		th.Fail("root", "192.0.2.1")
		l()
	}
	if _, blocked, wait := th.Enter("root", "192.0.2.1", ""); !blocked || wait < time.Minute {
		t.Errorf("after %d failures: %v %v", th.PerUser, blocked, wait)
	}
	if len(th.busy) != 0 {
		t.Errorf("left: %v", th.busy)
	}
}

// Audit D26: an IPv6 network is one address.
func TestThrottleCountsAnIPv6Network(t *testing.T) {
	th := NewThrottle()
	for i := 0; i < th.PerIP; i++ {
		th.Fail(fmt.Sprintf("user%d", i), fmt.Sprintf("2001:db8:0:1::%x", i+1))
	}
	if b, _ := th.Blocked("other", "2001:db8:0:1:ffff::9"); !b {
		t.Error("another address of the same /64 goes on")
	}
	if b, _ := th.Blocked("other", "2001:db8:0:2::1"); b {
		t.Error("another network is blocked too")
	}
}
