// Package secret encrypts credentials at rest with AES-256-GCM, in the same
// "iv:tag:ciphertext" hex format as the v0.2.0 Node server, so an adopted
// database keeps working.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
)

// ErrUnreadable: the value cannot be decrypted (wrong key or corrupt data).
var ErrUnreadable = errors.New("encrypted value cannot be decrypted")

type Box struct{ gcm cipher.AEAD }

func New(key []byte) (*Box, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block) // 12-byte nonce, 16-byte tag
	if err != nil {
		return nil, err
	}
	return &Box{gcm}, nil
}

// Encrypt returns "" for "" (no secret stored).
func (b *Box) Encrypt(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	iv := make([]byte, b.gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	sealed := b.gcm.Seal(nil, iv, []byte(plain), nil)
	ct, tag := sealed[:len(sealed)-b.gcm.Overhead()], sealed[len(sealed)-b.gcm.Overhead():]
	return hex.EncodeToString(iv) + ":" + hex.EncodeToString(tag) + ":" + hex.EncodeToString(ct), nil
}

// Decrypt returns "" for "" and ErrUnreadable for anything it cannot open —
// callers must not fall back to an empty password (REVIEW SEC-11).
func (b *Box) Decrypt(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	parts := strings.Split(stored, ":")
	if len(parts) != 3 {
		return "", ErrUnreadable
	}
	iv, err1 := hex.DecodeString(parts[0])
	tag, err2 := hex.DecodeString(parts[1])
	ct, err3 := hex.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(iv) != b.gcm.NonceSize() {
		return "", ErrUnreadable
	}
	plain, err := b.gcm.Open(nil, iv, append(ct, tag...), nil)
	if err != nil {
		return "", ErrUnreadable
	}
	return string(plain), nil
}

// LooksEncrypted tells a stored "iv:tag:ct" value from legacy plain text.
func LooksEncrypted(s string) bool {
	parts := strings.Split(s, ":")
	if len(parts) != 3 || len(parts[0]) != 24 || len(parts[1]) != 32 {
		return false
	}
	for _, p := range parts {
		if _, err := hex.DecodeString(p); err != nil {
			return false
		}
	}
	return true
}
