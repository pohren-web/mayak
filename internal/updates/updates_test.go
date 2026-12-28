package updates

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseNewest(t *testing.T) {
	v, at, err := ParseNewest("7.24.4 1789558341\n")
	if err != nil || v != "7.24.4" || !at.Equal(time.Unix(1789558341, 0)) {
		t.Fatalf("%q %v %v", v, at, err)
	}
	if v, _, err := ParseNewest("7.25beta5 1789557101"); err != nil || v != "7.25beta5" {
		t.Fatalf("beta: %q %v", v, err)
	}
	for _, bad := range []string{"", "<html>", "7.24.4", "latest 123"} {
		if _, _, err := ParseNewest(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Release notes in the upgrade server's layout (text written for the test).
const notes = "What's new in 7.30.2 (2027-Jan-05 10:00):\r\n\r\n" +
	"*) wifi - improved roaming between access points;\r\n" +
	"!) bgp - sessions are reset once after the upgrade;\r\n" +
	"*) console - fixed an issue with long lines\r\n" +
	"   continued on the next line;\r\n" +
	"*) ssh - fixed a pre-auth crash (CVE-2027-12345);\r\n" +
	"*) system - general stability improvements;\r\n" +
	"*) ipsec,ike2 - a component with a sub-component;\r\n" +
	"\r\n" +
	"If you use feature X, check its settings after the upgrade:\r\n" +
	"/interface/x/print\r\n"

func TestParseNotes(t *testing.T) {
	n := ParseNotes(notes)
	if n.Version != "7.30.2" || n.Date != "2027-Jan-05 10:00" {
		t.Fatalf("head: %+v", n)
	}
	var order []string
	for _, e := range n.Entries {
		order = append(order, e.Component)
	}
	// important and CVE lines first, then by component
	if strings.Join(order, " ") != "bgp ssh console ipsec,ike2 system wifi" {
		t.Fatalf("order: %v", order)
	}
	if !n.Entries[0].Important || fmt.Sprint(n.Entries[1].CVEs) != "[CVE-2027-12345]" {
		t.Errorf("flags: %+v", n.Entries[:2])
	}
	if n.Entries[2].Text != "fixed an issue with long lines continued on the next line;" {
		t.Errorf("continuation: %q", n.Entries[2].Text)
	}
	if len(n.Other) != 1 || !strings.HasPrefix(n.Other[0], "If you use feature X") || !strings.Contains(n.Other[0], "/interface/x/print") {
		t.Errorf("other: %q", n.Other)
	}
}

func TestSteps(t *testing.T) {
	have := map[string]bool{"7.23.6": true, "7.23.7": true, "7.24": true, "7.24.1": true, "7.24.2": true}
	exists := func(v string) bool { return have[v] }
	for _, c := range []struct{ from, to, want string }{
		{"7.23.5", "7.24.2", "7.23.6 7.23.7 7.24 7.24.1 7.24.2"},
		{"7.23.5", "7.23.7", "7.23.6 7.23.7"},
		{"7.24.1", "7.24.2", "7.24.2"},
		{"7.24.2", "7.24.2", ""},
		{"7.24.4", "7.24.2", ""},             // never down
		{"7.24.2", "7.25beta5", "7.25beta5"}, // pre-releases: only the target
		{"6.49.18", "7.24.2", "7.24.2"},      // another major: only the target
	} {
		if got := strings.Join(Steps(c.from, c.to, exists, 40), " "); got != c.want {
			t.Errorf("%s → %s: %q, want %q", c.from, c.to, got, c.want)
		}
	}
	if got := Steps("7.1", "7.24.2", func(string) bool { return true }, 5); len(got) != 5 {
		t.Errorf("max: %v", got)
	}
	// a version nobody has: found by FuzzSteps, it was asked for up to the end
	for _, to := range []string{"7.2000000000", "7.9223372036854775807"} {
		asked := 0
		Steps("7.0", to, func(string) bool { asked++; return false }, 40)
		if asked > 80 {
			t.Errorf("%s: asked for %d versions", to, asked)
		}
	}
}

func TestFeed(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/routeros/NEWESTa7.stable":
			fmt.Fprint(w, "7.30.2 1800000000\n")
		case "/routeros/NEWESTa7.long-term":
			fmt.Fprint(w, "7.29.9 1799990000\n")
		case "/routeros/NEWESTa7.testing":
			fmt.Fprint(w, "<html>maintenance</html>")
		case "/routeros/7.30.2/CHANGELOG":
			fmt.Fprint(w, notes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := &Feed{URL: srv.URL + "/routeros/"}
	got, err := f.Latest(context.Background())
	if len(got) != 2 || got[0].Version != "7.30.2" || got[1].Channel != "long-term" {
		t.Fatalf("%+v", got)
	}
	if err == nil || !strings.Contains(err.Error(), "testing") || !strings.Contains(err.Error(), "development") {
		t.Errorf("errors of the failed channels: %v", err)
	}
	if text, err := f.Changelog(context.Background(), "7.30.2"); err != nil || !strings.Contains(text, "roaming") {
		t.Errorf("changelog: %v", err)
	}
	if _, err := f.Changelog(context.Background(), "7.30.3"); err != ErrNotFound {
		t.Errorf("missing notes: %v", err)
	}
	if _, err := f.Changelog(context.Background(), "../etc"); err == nil {
		t.Error("a path was accepted as a version")
	}
}
