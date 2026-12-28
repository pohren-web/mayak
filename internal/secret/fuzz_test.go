package secret

// Fuzz test of the encrypted values (overnight fuzzing,
// the review of 2026-12-17): a stored value may be corrupt.

import (
	"bytes"
	"testing"
)

// FuzzBox: Decrypt of any stored text never panics and never opens a
// value it did not seal; every value comes back from Encrypt unchanged.
func FuzzBox(f *testing.F) {
	box, err := New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		f.Fatal(err)
	}
	sealed, _ := box.Encrypt("router password")
	f.Add(sealed, "router password")
	f.Add("00:00:00", "")
	f.Add("aabbccddeeff00112233445566778899:00112233445566778899aabbccddeeff:ab", "ü\x00")
	f.Fuzz(func(t *testing.T, stored, plain string) {
		LooksEncrypted(stored)
		// only the seeds' sealed value opens (a corpus kept from an earlier run
		// holds another sealing of the same text with the same key)
		if got, err := box.Decrypt(stored); err == nil && stored != "" && got != "router password" {
			t.Fatalf("opened %q as %q", stored, got)
		}
		s, err := box.Encrypt(plain)
		if err != nil {
			t.Fatal(err)
		}
		if plain != "" && !LooksEncrypted(s) {
			t.Fatalf("%q does not look encrypted", s)
		}
		if back, err := box.Decrypt(s); err != nil || back != plain {
			t.Fatalf("%q came back as %q (%v)", plain, back, err)
		}
	})
}
