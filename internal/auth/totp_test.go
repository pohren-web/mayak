package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"mayak/internal/secret"
)

// RFC 6238 appendix B (SHA-1), last 6 of the 8 digits.
func TestTOTPVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	for _, c := range []struct {
		unix int64
		want string
	}{{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"}, {1234567890, "005924"}, {2000000000, "279037"}} {
		if got := totpCode(key, c.unix/30); got != c.want {
			t.Errorf("t=%d: %s, want %s", c.unix, got, c.want)
		}
	}
}

func TestTOTPEnableUseReplayBackupDisable(t *testing.T) {
	s, uid := service(t)
	box, _ := secret.New(make([]byte, 32))
	s.Box = box
	ctx := context.Background()
	u := &User{ID: uid, Username: "u"}
	setup, err := s.SetupTOTP(ctx, u, "Mayak")
	if err != nil || !strings.HasPrefix(setup.URI, "otpauth://totp/Mayak:u?secret="+setup.Secret) {
		t.Fatalf("setup: %+v %v", setup, err)
	}
	key, _ := b32.DecodeString(setup.Secret)
	step := time.Now().Unix() / 30
	if _, err := s.EnableTOTP(ctx, u, "000000"); !errors.Is(err, ErrBadCode) && totpCode(key, step) != "000000" {
		t.Fatalf("wrong code enabled 2FA: %v", err)
	}
	codes, err := s.EnableTOTP(ctx, u, totpCode(key, step))
	if on, herr := s.HasTOTP(ctx, uid); err != nil || len(codes) != 8 || !on || herr != nil {
		t.Fatalf("enable: %v %v", codes, err)
	}
	if err := s.CheckSecondFactor(ctx, uid, totpCode(key, step)); !errors.Is(err, ErrBadCode) {
		t.Fatal("the code used to enable was accepted again")
	}
	next := totpCode(key, step+1) // clock drift window
	if err := s.CheckSecondFactor(ctx, uid, next); err != nil {
		t.Fatalf("next step: %v", err)
	}
	if err := s.CheckSecondFactor(ctx, uid, next); !errors.Is(err, ErrBadCode) {
		t.Fatal("a code was accepted twice")
	}
	if err := s.CheckSecondFactor(ctx, uid, strings.ToUpper(codes[0])); err != nil {
		t.Fatalf("backup code: %v", err)
	}
	if err := s.CheckSecondFactor(ctx, uid, codes[0]); !errors.Is(err, ErrBadCode) {
		t.Fatal("a backup code was accepted twice")
	}
	if left := s.BackupCodesLeft(ctx, uid); left != 7 {
		t.Fatalf("%d backup codes left, want 7", left)
	}
	var stored string
	s.DB.QueryRow("SELECT totp_secret FROM users WHERE id=?", uid).Scan(&stored)
	if strings.Contains(stored, setup.Secret) {
		t.Fatal("the TOTP secret is stored in clear")
	}
	err = s.DisableTOTP(ctx, uid)
	if on, herr := s.HasTOTP(ctx, uid); err != nil || on || herr != nil || s.BackupCodesLeft(ctx, uid) != 0 {
		t.Fatalf("disable: %v", err)
	}
}
