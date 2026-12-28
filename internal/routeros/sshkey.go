package routeros

// SSH keys instead of passwords (queue 118). Ed25519 only: short enough to
// paste, and RouterOS takes one for a user since 7.12.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

// NewKey makes a key pair: the private part as PEM, the public part as the
// one line RouterOS imports, and its fingerprint.
func NewKey() (private, public, fingerprint string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "mayak")
	if err != nil {
		return "", "", "", err
	}
	p, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", "", err
	}
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p))) + " mayak", ssh.FingerprintSHA256(p), nil
}

// ParseKey reads a private part NewKey made. The error never holds any of it.
func ParseKey(private string) (ssh.Signer, error) {
	s, err := ssh.ParsePrivateKey([]byte(private))
	if err != nil {
		return nil, errors.New("the stored SSH key cannot be read")
	}
	return s, nil
}
