package auth

// Known devices (attack review A10). Five wrong passwords for a user name
// from anyone close the sign-in for that name for the window, and on
// loopback every client shares 127.0.0.1, so a page in the admin's browser
// (DNS rebinding) or any local process locks the real admin out, again and
// again. A browser that signed in as a user before carries a device cookie
// for that user: a random id with a MAC under a key derived from the
// encryption key, so it survives a restart and cannot be made up. Its
// sign-ins are counted on their own: failures elsewhere — under that name,
// from that address — do not block it, and its own failures block only it.
// Without the cookie (a new browser, an API client) the limits are as they
// were (REVIEW SEC-3). The cookie proves nothing about the password: it only
// picks the counter.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

// DeviceKey derives the key of device cookies from the encryption key.
func DeviceKey(encryptionKey []byte) []byte {
	m := hmac.New(sha256.New, encryptionKey)
	m.Write([]byte("mayak device cookie v1"))
	return m.Sum(nil)
}

const deviceIDLen = 16

func deviceMAC(key []byte, user string, id []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("device\x00"))
	m.Write([]byte(strings.ToLower(user)))
	m.Write([]byte{0})
	m.Write(id)
	return m.Sum(nil)[:16]
}

// NewDevice returns a device cookie value for user; "" without a key.
func (s *Service) NewDevice(user string) string {
	if len(s.DeviceKey) == 0 {
		return ""
	}
	id := make([]byte, deviceIDLen)
	if _, err := rand.Read(id); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(append(id, deviceMAC(s.DeviceKey, user, id)...))
}

// Device checks a device cookie value for user and returns the device's id
// ("" when the value is missing, made up or another user's).
func (s *Service) Device(user, value string) string {
	if len(s.DeviceKey) == 0 || value == "" || len(value) > 64 {
		return ""
	}
	// Strict: the last character carries spare bits; a value changed only in
	// them would otherwise decode to the same bytes and pass as genuine
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != deviceIDLen+16 {
		return ""
	}
	id, mac := raw[:deviceIDLen], raw[deviceIDLen:]
	if !hmac.Equal(mac, deviceMAC(s.DeviceKey, user, id)) {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(id)
}
