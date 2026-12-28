package secret

import (
	"bytes"
	"errors"
	"testing"
)

func TestPassphraseRoundTrip(t *testing.T) {
	s, err := SealWithPassphrase("correct horse battery", "mayak-devices/1", []byte("router secrets"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(s.Data, []byte("router")) {
		t.Fatal("plain text in the sealed data")
	}
	got, err := OpenWithPassphrase("correct horse battery", "mayak-devices/1", s)
	if err != nil || string(got) != "router secrets" {
		t.Fatalf("%q %v", got, err)
	}
	for name, open := range map[string]func() error{
		"wrong passphrase": func() error { _, err := OpenWithPassphrase("wrong horse battery", "mayak-devices/1", s); return err },
		"other label":      func() error { _, err := OpenWithPassphrase("correct horse battery", "other/1", s); return err },
		"changed byte": func() error {
			c := *s
			c.Data = append([]byte{}, s.Data...)
			c.Data[0] ^= 1
			_, err := OpenWithPassphrase("correct horse battery", "mayak-devices/1", &c)
			return err
		},
		"absurd rounds": func() error {
			c := *s
			c.Iterations = 1 << 30
			_, err := OpenWithPassphrase("correct horse battery", "mayak-devices/1", &c)
			return err
		},
	} {
		if err := open(); !errors.Is(err, ErrPassphrase) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
