package selfupdate

// Fuzz test of Mayak's own release feed (overnight fuzzing,
// the review of 2026-12-17).

import (
	"net/url"
	"testing"
)

// FuzzRelease: Parse never panics, a release it takes has a version Newer
// can compare and a link that is http(s) or none; Newer is a strict order.
func FuzzRelease(f *testing.F) {
	f.Add(`{"tag_name":"v0.7.20","html_url":"https://github.com/x/y/releases/tag/v0.7.20","published_at":"2026-12-16T10:00:00Z"}`, "0.7.5", "0.7.4-dev")
	f.Add(`{"tag_name":"v1.0.0","html_url":"javascript:alert(1)","draft":false}`, "1.0.0", "01.0.0")
	f.Add(`{"tag_name":"v1.0.0-rc1","prerelease":true}`, "x", "")
	f.Fuzz(func(t *testing.T, body, a, b string) {
		if r, err := Parse([]byte(body)); err == nil {
			if _, ok := parse(r.Version); !ok {
				t.Fatalf("version %q taken", r.Version)
			}
			if r.URL != "" {
				u, err := url.Parse(r.URL)
				if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
					t.Fatalf("link %q taken", r.URL)
				}
			}
		}
		if Newer(a, b) && Newer(b, a) {
			t.Fatalf("%q and %q both newer", a, b)
		}
		if Newer(a, a) {
			t.Fatalf("%q newer than itself", a)
		}
	})
}
