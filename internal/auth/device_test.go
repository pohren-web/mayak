package auth

import (
	"strings"
	"testing"
)

// Attack review A10: a device cookie is accepted only as it was given out;
// a value changed in the spare bits of its last character (which decodes to
// the same bytes) is refused too. Found by a 1-in-~1000 flake of
// test/api/login-device.test.js, which changes the last two characters.
func TestDeviceCookieOnlyAsGiven(t *testing.T) {
	s := &Service{DeviceKey: DeviceKey([]byte("0123456789abcdef0123456789abcdef"))}
	v := s.NewDevice("admin")
	if v == "" || s.Device("admin", v) == "" {
		t.Fatal("a fresh cookie is refused")
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, v[len(v)-1])
	for d := 1; d < 4; d++ { // the same upper four bits, other spare bits
		alt := alphabet[(last&^3)|((last+d)&3)]
		if s.Device("admin", v[:len(v)-1]+string(alt)) != "" {
			t.Fatalf("%q accepted for %q", alt, v[len(v)-1])
		}
	}
	if s.Device("olga", v) != "" {
		t.Fatal("another user's cookie accepted")
	}
}
