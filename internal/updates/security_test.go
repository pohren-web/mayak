package updates

import (
	"reflect"
	"testing"
)

// Release notes with every kind of line (text written for the test).
const securityNotes = "What's new in 7.30.3 (2027-Feb-01 09:00):\n\n" +
	"Important note!!! A vulnerability in the web server is fixed in this version; upgrade the routers that run it.\n\n" +
	"*) wifi - improved roaming between access points;\n" +
	"!) bgp - sessions reset once after the upgrade;\n" +
	"*) ssh - fixed a crash on a crafted packet (CVE-2027-12345);\n" +
	"*) user - fixed privilege escalation for a read-only group;\n" +
	"*) dns - fixed a denial-of-service with long names;\n" +
	"*) security - reworded the console text;\n" +
	"*) console - improved the help of /system;\n"

func TestSecurityLines(t *testing.T) {
	got := map[string]bool{}
	for _, e := range SecurityLines(ParseNotes(securityNotes)) {
		got[e.Component] = true
		if e.CVEs == nil {
			t.Errorf("%s: cves is nil, not []", e.Component)
		}
	}
	want := map[string]bool{"notice": true, "ssh": true, "user": true, "dns": true, "security": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("security lines: %v, want %v (\"!)\" alone and plain fixes are not)", got, want)
	}
	if lines := SecurityLines(ParseNotes("What's new in 7.30.4 (2027-Feb-09 09:00):\n\n!) bgp - sessions reset once;\n*) wifi - faster;\n")); len(lines) != 0 {
		t.Fatalf("no security line expected: %+v", lines)
	}
	n := SecurityLines(ParseNotes("Notice: fixes CVE-2027-1000 and CVE-2027-22222 in the IPsec stack.\n\n*) ipsec - faster;\n"))
	if len(n) != 1 || n[0].Component != "notice" || !reflect.DeepEqual(n[0].CVEs, []string{"CVE-2027-1000", "CVE-2027-22222"}) {
		t.Fatalf("notice with CVE ids: %+v", n)
	}
}

func TestBranch(t *testing.T) {
	for in, want := range map[string]string{"7.23.4": "7.23", "7.23": "7.23", "7.25beta5": "", "7.25rc1": "", "": "", "latest": ""} {
		if got := Branch(in); got != want {
			t.Errorf("Branch(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBehindCountsRoutersOfTheBranch(t *testing.T) {
	installed := map[string]int{"7.24.1": 3, "7.24.4": 2, "7.24.5": 1, "7.23.4": 7, "7.25beta5": 1}
	for v, want := range map[string]int{"7.24.5": 5, "7.24.2": 3, "7.24.1": 0, "7.23.5": 7, "7.22.9": 0} {
		if got := behind(installed, v); got != want {
			t.Errorf("behind %s = %d, want %d", v, got, want)
		}
	}
	if olderPatch("7.24.9", "7.25.1") || olderPatch("7.24.1", "7.24.1") || !olderPatch("7.24", "7.24.1") {
		t.Error("olderPatch: only the same branch, only an older patch")
	}
}

// SPEC M17.9: after an edit, the lines new or changed since the first text
// are marked, and the first text's lines the current one lacks are kept.
func TestCompareLines(t *testing.T) {
	first := allLines(ParseNotes("What's new in 7.30.3 (2027-Feb-01 09:00):\n\n" +
		"*) ssh - fixed a crash on a crafted packet;\n*) dns - fixed a denial-of-service with long names;\n*) wifi - faster;\n"))
	now := SecurityLines(ParseNotes("What's new in 7.30.3 (2027-Feb-01 09:00):\n\n" +
		"*) ssh - fixed a crash on a crafted packet (CVE-2027-12345);\n*) dns - fixed a denial-of-service with long names;\n" +
		"*) user - fixed privilege escalation;\n*) wifi - faster;\n"))
	gone := compareLines(now, first)
	edited := map[string]bool{}
	for _, e := range now {
		edited[e.Component] = e.Edited
	}
	if !reflect.DeepEqual(edited, map[string]bool{"ssh": true, "dns": false, "user": true}) {
		t.Fatalf("edited: %v", edited)
	}
	if len(gone) != 1 || gone[0].Component != "ssh" || gone[0].Text != "fixed a crash on a crafted packet;" {
		t.Fatalf("before: %+v", gone)
	}
	if g := compareLines(now, now); len(g) != 0 {
		t.Fatalf("the same text: %+v", g)
	}
}
