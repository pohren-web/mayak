package logrules

import "testing"

// SPEC M17.5: a site's block sums its devices' items up by kind; an account
// or an address is joined only with itself; problems first.
func TestSiteDigest(t *testing.T) {
	gw := SiteDevice{ID: 1, Name: "gw",
		Problems: []DigestItem{{Kind: "login-failures", Count: 5}, {Kind: "flapping", Key: "ether2", Count: 3}},
		Changes:  []DigestItem{{Kind: "changed-by", Key: "olga", Count: 2}, {Kind: "new-source", Key: "192.0.2.7", Count: 1}}}
	sw := SiteDevice{ID: 2, Name: "sw",
		Problems: []DigestItem{{Kind: "login-failures", Count: 4}, {Kind: "flapping", Key: "ether9", Count: 4}},
		Changes:  []DigestItem{{Kind: "changed-by", Key: "olga", Count: 1}, {Kind: "changed-by", Key: "ivan", Count: 1}}}
	got := SiteDigest([]SiteDevice{gw, sw})
	want := []string{
		"9 failed logins on 2 routers",
		"ports going up and down on 2 routers (7 times)",
		"3 configuration changes by olga on 2 routers",
		"1 configuration change by ivan on 1 router",
		"logins from 192.0.2.7, not seen before, on 1 router",
	}
	if len(got) != len(want) {
		t.Fatalf("%d items: %+v", len(got), got)
	}
	for i, w := range want {
		if got[i].Title != w {
			t.Errorf("item %d: %q, want %q", i, got[i].Title, w)
		}
	}
	if r := got[2].Routers; len(r) != 2 || r[0].Name != "gw" || r[1].Name != "sw" || !got[2].Change || got[0].Change {
		t.Fatalf("olga: %+v", got[2])
	}
	if got := SiteDigest(nil); got == nil || len(got) != 0 {
		t.Fatalf("no devices: %v", got)
	}
}
