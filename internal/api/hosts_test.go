package api

import (
	"os"
	"strings"
	"testing"

	"mayak/internal/config"
)

// A9: a DNS rebinding page has a name of its own; addresses, localhost, this
// computer's name and listed names are answered, nothing else.
func TestHostAllowed(t *testing.T) {
	s := &Server{Cfg: &config.Config{AllowedHosts: []string{"mayak.example.com", ".corp.example"}}}
	me, _ := os.Hostname()
	ok := []string{"", "127.0.0.1", "127.0.0.1:3000", "[::1]:3000", "::1", "192.0.2.223:3000", "localhost:3000", "LOCALHOST",
		"app.localhost:3000", "mayak.example.com", "MAYAK.example.com.:3443", "nms.corp.example", "a.b.corp.example:3000"}
	if me != "" {
		ok = append(ok, strings.ToUpper(me)+":3000")
	}
	for _, h := range ok {
		if !s.hostAllowed(h) {
			t.Errorf("%q refused", h)
		}
	}
	for _, h := range []string{"attacker.example:3000", "mayak.example.com.attacker.example", "corp.example.evil", "localhost.attacker.example", "xcorp.example"} {
		if s.hostAllowed(h) {
			t.Errorf("%q answered", h)
		}
	}
	if !(&Server{Cfg: &config.Config{AllowedHosts: []string{"*"}}}).hostAllowed("anything.example") {
		t.Error(`"*" does not answer any host`)
	}
}
