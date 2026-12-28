package routeros

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestSignsInWithTheKeyAndNeverSendsThePassword(t *testing.T) {
	private, public, fp, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseKey(private)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(public, "ssh-ed25519 ") || strings.ContainsAny(public, "\r\n\"") || ssh.FingerprintSHA256(key.PublicKey()) != fp {
		t.Fatalf("public part %q, fingerprint %q", public, fp)
	}
	installed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(public))
	if err != nil {
		t.Fatal(err)
	}

	known := false // whether the router has the public part
	r := startFakeRouter(t, newSigner(t))
	r.publicKey = func(k ssh.PublicKey) error {
		if known && bytes.Equal(k.Marshal(), installed.Marshal()) {
			return nil
		}
		return errors.New("unknown key")
	}
	cfg := Config{Addr: r.addr(), User: "u", Password: "secret", Key: key}
	refused := New(cfg)
	defer refused.Close()
	if _, err := refused.Run(ctxT(t, 5*time.Second), "x"); err == nil || !isRefused(err) {
		t.Fatalf("a key the router does not know: %v", err)
	}
	if n := r.auths.Load(); n != 0 {
		t.Fatalf("the password was sent %d time(s)", n)
	}
	known = true
	c := New(cfg)
	defer c.Close()
	if _, err := c.Run(ctxT(t, 5*time.Second), "x"); err != nil {
		t.Fatal(err)
	}
	if n := r.auths.Load(); n != 0 {
		t.Fatalf("the password was sent %d time(s)", n)
	}
	if goodLoginKey(cfg) == goodLoginKey(Config{Addr: cfg.Addr, User: "u", Password: "secret"}) {
		t.Error("a login with the key vouches for the password")
	}
}

func TestParseKeyTellsNothingOfTheKey(t *testing.T) {
	if _, err := ParseKey("PRIVATE-STUFF"); err == nil || strings.Contains(err.Error(), "STUFF") {
		t.Errorf("err %v", err)
	}
}
