package secret

// Encryption with a passphrase (SPEC M2.7: a device bundle carried to another
// instance): PBKDF2-HMAC-SHA256 makes the key from the passphrase and a
// random salt, AES-256-GCM seals the data with a label as associated data, so
// a bundle opens only as what it was made for.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// PassIterations: PBKDF2 rounds (OWASP 2023 for HMAC-SHA256).
const PassIterations = 600000

// Sealed is what a passphrase seals: everything but the passphrase.
type Sealed struct {
	Iterations int    `json:"iterations"`
	Salt       []byte `json:"salt"`  // 16 bytes
	Nonce      []byte `json:"nonce"` // 12 bytes
	Data       []byte `json:"data"`  // ciphertext with its tag
}

// ErrPassphrase: a wrong passphrase, or data that was changed.
var ErrPassphrase = errors.New("wrong passphrase or damaged data")

func passKey(passphrase string, salt []byte, iter int) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, iter, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SealWithPassphrase encrypts plain under passphrase; label is bound to it.
func SealWithPassphrase(passphrase, label string, plain []byte) (*Sealed, error) {
	s := &Sealed{Iterations: PassIterations, Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	if _, err := rand.Read(s.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(s.Nonce); err != nil {
		return nil, err
	}
	gcm, err := passKey(passphrase, s.Salt, s.Iterations)
	if err != nil {
		return nil, err
	}
	s.Data = gcm.Seal(nil, s.Nonce, plain, []byte(label))
	return s, nil
}

// OpenWithPassphrase decrypts what SealWithPassphrase made with the same
// passphrase and label. Iterations outside 100 000..10 000 000 are refused
// (a crafted file must not make the server spin).
func OpenWithPassphrase(passphrase, label string, s *Sealed) ([]byte, error) {
	if s == nil || s.Iterations < 100000 || s.Iterations > 10000000 || len(s.Salt) != 16 || len(s.Nonce) != 12 {
		return nil, ErrPassphrase
	}
	gcm, err := passKey(passphrase, s.Salt, s.Iterations)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, s.Nonce, s.Data, []byte(label))
	if err != nil {
		return nil, ErrPassphrase
	}
	return plain, nil
}
