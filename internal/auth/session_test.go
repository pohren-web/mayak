package auth

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"mayak/internal/store"
)

func service(t *testing.T) (*Service, int64) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	res, err := db.Exec("INSERT INTO users (username, password_hash, role) VALUES ('u', 'x', 'viewer')")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return &Service{DB: db, AccessTTL: time.Minute, RefreshTTL: time.Hour, Throttle: NewThrottle()}, id
}

// Two browser tabs refresh with the same cookie at once: the second one is a
// race, not theft — it gets an access token and the session survives.
func TestRefreshRaceInCookieModeKeepsTheSession(t *testing.T) {
	s, uid := service(t)
	ctx := context.Background()
	tok, _, _ := s.NewSession(ctx, uid, "", "")
	first, _, _, err := s.Refresh(ctx, tok.Refresh, true)
	if err != nil {
		t.Fatal(err)
	}
	second, _, _, err := s.Refresh(ctx, tok.Refresh, true)
	if !errors.Is(err, ErrRefreshRace) || second.Access == "" || second.Refresh != "" {
		t.Fatalf("race: %v %+v", err, second)
	}
	if _, _, err := s.Authenticate(ctx, second.Access); err != nil {
		t.Fatalf("access token from the race path: %v", err)
	}
	if _, _, _, err := s.Refresh(ctx, first.Refresh, true); err != nil {
		t.Fatalf("session did not survive a tab race: %v", err)
	}
}

// Outside cookie mode (API clients) the same replay is treated as theft.
func TestRefreshReplayInBodyModeRevokes(t *testing.T) {
	s, uid := service(t)
	ctx := context.Background()
	tok, sess, _ := s.NewSession(ctx, uid, "", "")
	if _, _, _, err := s.Refresh(ctx, tok.Refresh, false); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.Refresh(ctx, tok.Refresh, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("replay accepted: %v", err)
	}
	if s.SessionAlive(ctx, sess.ID) {
		t.Fatal("session survived a replayed refresh token")
	}
}

func TestExpiredAccessTokenIsRejected(t *testing.T) {
	s, uid := service(t)
	s.AccessTTL = -time.Second
	tok, _, _ := s.NewSession(context.Background(), uid, "", "")
	if _, _, err := s.Authenticate(context.Background(), tok.Access); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expired access token accepted: %v", err)
	}
	if _, _, err := s.Authenticate(context.Background(), tok.Refresh); !errors.Is(err, ErrInvalid) {
		t.Fatal("refresh token accepted as access token")
	}
}

func TestThrottleWindow(t *testing.T) {
	th := &Throttle{Window: 50 * time.Millisecond, PerUser: 2, PerIP: 3, byUser: map[string][]time.Time{}, byIP: map[string][]time.Time{}}
	th.Fail("Alice", "10.0.0.1")
	th.Fail("alice", "10.0.0.1")
	if b, wait := th.Blocked("ALICE", "10.0.0.9"); !b || wait <= 0 {
		t.Fatal("user limit ignores case or address")
	}
	if b, _ := th.Blocked("bob", "10.0.0.1"); b {
		t.Fatal("per-address limit hit too early")
	}
	th.Fail("carol", "10.0.0.1")
	if b, _ := th.Blocked("bob", "10.0.0.1"); !b {
		t.Fatal("per-address limit not applied")
	}
	time.Sleep(60 * time.Millisecond)
	if b, _ := th.Blocked("alice", "10.0.0.1"); b {
		t.Fatal("window does not slide")
	}
}

func TestPolicy(t *testing.T) {
	for pw, ok := range map[string]bool{"short": false, "Admin": false, "alice-long": false, "ааааааааааа": false, "Good-Pass-10": true, "пароль-длинный": true} {
		if got := CheckPolicy("alice-long", pw) == ""; got != ok {
			t.Errorf("CheckPolicy(%q) ok=%v, want %v", pw, got, ok)
		}
	}
}
