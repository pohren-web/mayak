package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"mayak/internal/auth"
	"mayak/internal/config"
	"mayak/internal/fleet"
	"mayak/internal/secret"
	"mayak/internal/store"
)

// testServer: the API over a database of its own, without the background
// tasks, and a superadmin "root".
func testServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "mayak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	box, _ := secret.New(make([]byte, 32))
	a := &auth.Service{DB: db, AccessTTL: time.Minute, RefreshTTL: time.Hour, Throttle: auth.NewThrottle(), Box: box}
	hash, err := auth.HashPassword("Root-Pass-123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (username, password_hash, role, scope_mode) VALUES ('root', ?, 'superadmin', 'all')", hash); err != nil {
		t.Fatal(err)
	}
	s := &Server{Cfg: &config.Config{}, Auth: a, Store: &fleet.Store{DB: db, Box: box}, Hub: NewHub(), Public: fstest.MapFS{}, Settings: config.NewRuntime(nil)}
	return s, s.Handler()
}

func postJSON(h http.Handler, path string, body any) (int, map[string]any) {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, "http://localhost"+path, strings.NewReader(string(b)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	out := map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// Audit D13: the right password opens no session when it could not be read
// whether the account has a second step.
func TestSignInRefusedWhenTheSecondFactorIsNotRead(t *testing.T) {
	s, h := testServer(t)
	creds := map[string]string{"username": "root", "password": "Root-Pass-123"}
	if code, out := postJSON(h, "/api/auth/login", creds); code != 200 || out["accessToken"] == nil {
		t.Fatalf("an account without a second step: %d %v", code, out)
	}
	if _, err := s.Auth.DB.Exec("DROP TABLE passkeys"); err != nil {
		t.Fatal(err)
	}
	code, out := postJSON(h, "/api/auth/login", creds)
	if code != http.StatusInternalServerError || out["accessToken"] != nil {
		t.Fatalf("the passkeys could not be read: %d %v, want 500 and no session", code, out)
	}
	var n int
	if err := s.Auth.DB.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM sessions").Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d sessions (%v), want the first only", n, err)
	}
}
