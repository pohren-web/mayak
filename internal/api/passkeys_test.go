package api

import (
	"crypto/tls"
	"net/http/httptest"
	"strings"
	"testing"
)

// SPEC M1.8: the relying party is the host name the browser used; passkeys
// only over HTTPS or on localhost, never at an address.
func TestRelyingParty(t *testing.T) {
	for _, c := range []struct {
		host   string
		https  bool
		rpID   string
		reason string
	}{
		{"localhost:3000", false, "localhost", ""},
		{"mayak.localhost:3000", false, "mayak.localhost", ""},
		{"Mayak.Example.org", true, "mayak.example.org", ""},
		{"mayak.example.org.:3443", true, "mayak.example.org", ""},
		{"mayak.example.org:3000", false, "", "need HTTPS"},
		{"127.0.0.1:3000", false, "", "not an address"},
		{"192.0.2.223:3443", true, "", "not an address"},
		{"[::1]:3000", false, "", "not an address"},
	} {
		r := httptest.NewRequest("GET", "/api/auth/passkeys", nil)
		r.Host = c.host
		if c.https {
			r.TLS = &tls.ConnectionState{}
		} else {
			r.TLS = nil
		}
		wa, rpID, why := relyingParty(r)
		if c.reason != "" {
			if wa != nil || !strings.Contains(why, c.reason) {
				t.Errorf("%s https=%v: %q, want a refusal with %q", c.host, c.https, why, c.reason)
			}
			continue
		}
		if wa == nil || rpID != c.rpID || why != "" {
			t.Errorf("%s https=%v: rpID %q why %q, want %q", c.host, c.https, rpID, why, c.rpID)
		}
	}
}
