package updates

// Fuzz tests of the RouterOS release feed (overnight fuzzing,
// the review of 2026-12-17): MikroTik's server - or whoever answers
// for it - writes the newest-version files and the release notes; a user
// types the versions of the notes page.

import (
	"strings"
	"testing"

	"mayak/internal/routeros"
)

// FuzzNotes: ParseNewest and ParseNotes never panic; important and CVE
// lines come first; every CVE named is in the line's text.
func FuzzNotes(f *testing.F) {
	for _, s := range []string{"7.24.4 1789558341", "7.25beta2 1789558341\n", "x",
		"What's new in 7.24.4 (2026-Sep-25 10:00):\n\n!) ipsec - fixed CVE-2026-12345;\n*) bridge - fixed a crash\n  continued here\n*) no component\nMore text\n\r\n",
		"*) a, b/c - x CVE-2025-1 CVE-2025-99999\n!)\n*)  - \n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		ParseNewest(text)
		n := ParseNotes(text)
		if n.Entries == nil || n.Other == nil {
			t.Fatal("nil lists")
		}
		seenOther := false
		for _, e := range n.Entries {
			if e.CVEs == nil {
				t.Fatal("nil CVE list")
			}
			for _, c := range e.CVEs {
				if !strings.Contains(e.Text, c) {
					t.Fatalf("CVE %s not in %q", c, e.Text)
				}
			}
			first := e.Important || len(e.CVEs) > 0
			if first && seenOther {
				t.Fatalf("an important line after an ordinary one: %+v", n.Entries)
			}
			seenOther = seenOther || !first
		}
	})
}

// FuzzSteps: the versions between two are in order, after installed and up
// to target, at most max (but a pre-release target alone) - and asking for
// them asks the feed a bounded number of times: each "exists" is a
// request to MikroTik's server.
func FuzzSteps(f *testing.F) {
	for _, p := range [][2]string{{"7.23.5", "7.24.2"}, {"7.24.4", "7.24.4"}, {"7.24", "7.25beta2"}, {"6.49.8", "7.24"}, {"7.9", "7.10"}, {"7.24.4", "7.23"}} {
		f.Add(p[0], p[1], uint8(40), uint64(0xffffffffffffffff))
		f.Add(p[0], p[1], uint8(3), uint64(0x5555))
	}
	f.Fuzz(func(t *testing.T, installed, target string, max uint8, mask uint64) {
		calls := 0
		exists := func(v string) bool {
			calls++
			if calls > 1000 {
				t.Fatalf("Steps(%q, %q, max %d) asked the feed more than 1000 times", installed, target, max)
			}
			return mask>>(uint(calls)%64)&1 == 1
		}
		out := Steps(installed, target, exists, int(max))
		if len(out) > int(max) && !(len(out) == 1 && out[0] == target) {
			t.Fatalf("%d steps, max %d", len(out), max)
		}
		prev := installed
		for _, v := range out {
			if routeros.CompareVersions(prev, v) >= 0 || routeros.CompareVersions(v, target) > 0 {
				t.Fatalf("Steps(%q, %q) = %q: out of order", installed, target, out)
			}
			prev = v
		}
	})
}
