package fleet

import (
	"fmt"
	"testing"
)

func TestAnyAddress(t *testing.T) {
	for allowed, want := range map[string]bool{"": true, "0.0.0.0/0": true, "0.0.0.0/0,::/0": true, "192.0.2.0/24;0.0.0.0/0": true, "192.0.2.0/24": false, "192.0.2.0/24,198.51.100.7/32": false, "::/0": false} {
		if AnyAddress(allowed) != want {
			t.Errorf("%q: %v", allowed, !want)
		}
	}
}

// Queue 165: which accounts are worth telling after a poll.
func TestNewAccounts(t *testing.T) {
	a := func(name, rights string, off ...bool) AccountSnap {
		return AccountSnap{Name: name, Rights: rights, Disabled: len(off) > 0}
	}
	for name, c := range map[string]struct {
		before, after []AccountSnap
		want          string
	}{
		"never read":            {nil, []AccountSnap{a("x", "full")}, ""},
		"nothing new":           {[]AccountSnap{a("x", "full")}, []AccountSnap{a("x", "full")}, ""},
		"a new one":             {[]AccountSnap{a("x", "full")}, []AccountSnap{a("x", "full"), a("y", "read")}, "account-new y;"},
		"a new one that is off": {[]AccountSnap{a("x", "full")}, []AccountSnap{a("x", "full"), a("y", "read", true)}, ""},
		"switched on":           {[]AccountSnap{a("x", "full"), a("y", "read", true)}, []AccountSnap{a("x", "full"), a("y", "read")}, "account-new y;"},
		"Mayak's own":           {[]AccountSnap{a("x", "full")}, []AccountSnap{a("x", "full"), a("mayak-ro", "read")}, ""},
		"full rights":           {[]AccountSnap{a("x", "write")}, []AccountSnap{a("x", "full")}, "account-rights x;"},
		"rights were not known": {[]AccountSnap{a("x", "")}, []AccountSnap{a("x", "full")}, ""},
		"fewer rights":          {[]AccountSnap{a("x", "full")}, []AccountSnap{a("x", "read")}, ""},
		"removed":               {[]AccountSnap{a("x", "full"), a("y", "read")}, []AccountSnap{a("x", "full")}, ""},
	} {
		got := ""
		for _, n := range NewAccounts(c.before, c.after, "mayak-ro") {
			got += fmt.Sprintf("%s %s;", n.Kind, n.Name)
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
