package api

import (
	"net/http/httptest"
	"testing"

	"mayak/internal/config"
)

func TestForwarded(t *testing.T) {
	proxies, err := config.ParseTrustedProxies("127.0.0.1, 10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Cfg: &config.Config{TrustedProxies: proxies}}
	cases := []struct {
		name, peer, xff, proto, host string
		ip, wantHost                 string
		https                        bool
	}{
		{"trusted proxy", "127.0.0.1:5000", "203.0.113.7", "https", "mayak.example.com", "203.0.113.7", "mayak.example.com", true},
		{"spoofed first hop ignored", "127.0.0.1:5000", "1.2.3.4, 203.0.113.7", "https", "", "203.0.113.7", "127.0.0.1:3000", true},
		{"chain of our proxies", "10.0.0.5:5000", "203.0.113.7, 127.0.0.1", "http", "", "203.0.113.7", "127.0.0.1:3000", false},
		{"untrusted peer", "198.51.100.9:5000", "203.0.113.7", "https", "evil.example", "198.51.100.9", "127.0.0.1:3000", false},
		{"garbled hop", "127.0.0.1:5000", "nonsense", "", "", "127.0.0.1", "127.0.0.1:3000", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "http://127.0.0.1:3000/api/health", nil)
		r.RemoteAddr = c.peer
		r.Header.Set("X-Forwarded-For", c.xff)
		if c.proto != "" {
			r.Header.Set("X-Forwarded-Proto", c.proto)
		}
		if c.host != "" {
			r.Header.Set("X-Forwarded-Host", c.host)
		}
		got := s.forwarded(r)
		if ip := clientIP(got); ip != c.ip {
			t.Errorf("%s: client %q, want %q", c.name, ip, c.ip)
		}
		if got.Host != c.wantHost {
			t.Errorf("%s: host %q, want %q", c.name, got.Host, c.wantHost)
		}
		if isHTTPS(got) != c.https {
			t.Errorf("%s: https %v, want %v", c.name, isHTTPS(got), c.https)
		}
	}
	// no proxies configured: headers never believed
	s = &Server{Cfg: &config.Config{}}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("X-Forwarded-Proto", "https")
	if got := s.forwarded(r); clientIP(got) != "127.0.0.1" || isHTTPS(got) {
		t.Errorf("without TRUSTED_PROXIES the headers were believed")
	}
}

func TestParseTrustedProxies(t *testing.T) {
	for _, bad := range []string{"*", "0.0.0.0/0", "::/0", "example.com", "10.0.0.1:80", ","} {
		if _, err := config.ParseTrustedProxies(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	p, err := config.ParseTrustedProxies("::1,10.1.2.3/16")
	if err != nil || len(p) != 2 || p[1].String() != "10.1.0.0/16" {
		t.Errorf("got %v %v", p, err)
	}
}
