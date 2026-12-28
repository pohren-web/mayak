package auth

import (
	"context"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// Audit D23: the policy promises 128 characters; bcrypt takes 72 bytes, 36
// Cyrillic letters. Every password the policy accepts can be kept, and all of
// it counts.
func TestLongPasswords(t *testing.T) {
	cyrillic := strings.Repeat("щит", 14) // 42 letters, 84 bytes
	for _, pw := range []string{"short-Pass-1", strings.Repeat("a1", 36), strings.Repeat("a1", 36) + "x", cyrillic, strings.Repeat("щ1", 64)} {
		if msg := CheckPolicy("u", pw); msg != "" {
			t.Fatalf("%q: %s", pw, msg)
		}
		hash, err := HashPassword(pw)
		if err != nil {
			t.Fatalf("%d bytes: %v", len(pw), err)
		}
		if !SamePassword(hash, pw) {
			t.Errorf("%d bytes: its own hash refuses it", len(pw))
		}
		if SamePassword(hash, pw+"!") || SamePassword(hash, pw[:len(pw)-1]) {
			t.Errorf("%d bytes: another password passes", len(pw))
		}
		if outdated(hash, pw) {
			t.Errorf("%d bytes: a new hash is outdated", len(pw))
		}
	}
	// the digest that is hashed for a long password is no password itself
	hash, _ := HashPassword(cyrillic)
	if SamePassword(hash, string(digest(cyrillic))) {
		t.Error("the digest signs in")
	}
}

// A long password adopted from v0.2.0 was cut at 72 bytes by its bcrypt: it
// signs in, and its hash is replaced by one of the whole password.
func TestLongPasswordOfTheOldVersion(t *testing.T) {
	s, uid := service(t)
	ctx := context.Background()
	pw := strings.Repeat("пароль", 8) // 96 bytes
	old, err := bcrypt.GenerateFromPassword([]byte(pw)[:72], BcryptCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec("UPDATE users SET password_hash=? WHERE id=?", string(old), uid); err != nil {
		t.Fatal(err)
	}
	if u, err := s.CheckPassword(ctx, "u", pw); err != nil || u.ID != uid {
		t.Fatalf("the old hash refuses it: %v", err)
	}
	if _, err := s.CheckPassword(ctx, "u", pw[:72]+"something else"); err == nil {
		t.Fatal("only the start of the password counts after the first sign-in")
	}
	if _, err := s.CheckPassword(ctx, "u", pw); err != nil {
		t.Fatalf("the new hash refuses it: %v", err)
	}
	if err := s.ChangePassword(ctx, &User{ID: uid, Username: "u"}, pw, strings.Repeat("новый", 9)); err != nil {
		t.Fatalf("changing a long password: %v", err)
	}
}

// Audit D13: when the database does not answer, "has a second factor" is an
// error, not "no".
func TestSecondFactorNotReadIsNoNo(t *testing.T) {
	s, uid := service(t)
	ctx := context.Background()
	if on, err := s.HasPasskey(ctx, uid); on || err != nil {
		t.Fatalf("no passkey: %v %v", on, err)
	}
	if _, err := s.DB.Exec("DROP TABLE passkeys"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.HasPasskey(ctx, uid); err == nil {
		t.Error("passkeys not read, and no error")
	}
	s.DB.Close()
	if _, err := s.HasTOTP(ctx, uid); err == nil {
		t.Error("the second factor not read, and no error")
	}
}
