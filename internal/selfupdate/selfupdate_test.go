package selfupdate

import "testing"

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.7.5", "0.7.4", true},
		{"0.7.5", "0.7.4-dev", true},
		{"0.7.4", "0.7.4-dev", false}, // a dev build of the same version
		{"0.7.4", "0.7.4", false},
		{"0.7.3", "0.7.4", false},
		{"0.10.0", "0.9.9", true}, // numbers, not text
		{"1.0.0", "0.99.99", true},
		{"0.7", "0.6.0", false}, // not X.Y.Z: never newer
		{"0.7.x", "0.6.0", false},
		{"0.7.05", "0.7.4", false},
		{"0.7.5", "", false},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestParse(t *testing.T) {
	r, err := Parse([]byte(`{"tag_name":"v0.7.5","html_url":"https://github.com/pohren-web/mayak/releases/tag/v0.7.5","published_at":"2026-12-20T10:00:00Z","draft":false,"prerelease":false,"body":"notes"}`))
	if err != nil || r.Version != "0.7.5" || r.URL != "https://github.com/pohren-web/mayak/releases/tag/v0.7.5" || r.Published.IsZero() {
		t.Fatalf("Parse = %+v, %v", r, err)
	}
	// a link the UI would show must not run anything
	r, err = Parse([]byte(`{"tag_name":"0.7.5","html_url":"javascript:alert(1)"}`))
	if err != nil || r.URL != "" {
		t.Fatalf("javascript: link kept: %+v, %v", r, err)
	}
	for _, bad := range []string{`{"tag_name":"v0.7.6","prerelease":true}`, `{"tag_name":"v0.7.6","draft":true}`, `{"tag_name":"latest"}`, `[]`, `not json`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("Parse(%s): accepted", bad)
		}
	}
}
