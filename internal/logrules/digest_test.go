package logrules

import (
	"strings"
	"testing"
	"time"
)

// SPEC M17.5, with messages as a CHR 7.24.4 writes them.
func TestDigest(t *testing.T) {
	base := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC).UnixMilli()
	var lines []DigestLine
	add := func(topics, msg string, sev int) {
		lines = append(lines, DigestLine{TS: base + int64(len(lines))*60000, Severity: sev, Topics: topics, Message: msg})
	}
	for i := 0; i < 4; i++ {
		add("system,error,critical", "login failure for user admin from 203.0.113.9 via ssh", 2)
	}
	add("system,error,critical", "login failure for user root from 198.51.100.4 via winbox", 2)
	for i := 0; i < 3; i++ {
		add("interface,info", "ether2 link down", 6)
		add("interface,info", "ether2 link up", 6)
		add("interface,info", "wg-hq link down", 6)
	}
	add("interface,info", "ether5 link down", 6) // once: not flapping
	add("system,info", `filter rule added by api:admin@:: (*1 = /ip firewall filter add action=passthrough chain=forward comment="x")`, 6)
	add("system,info", "router rebooted by ssh-cmd:mayak-rw@10.0.2.2/reboot", 6) // a reboot: not a configuration change
	add("system,info", "interface list member removed by api:admin@::/action:2 (/interface list member remove *1)", 6)
	add("system,info", "device changed by winbox-3.41/tcp-msg(winbox):mayak-rw@10.0.0.5 (/interface set ether3 comment=x)", 6)
	add("system,info", "device changed by winbox-3.41/tcp-msg(winbox):olga@10.0.0.9 (/interface set ether4 disabled=yes)", 6)
	add("system,info,account", "user anna logged in from 192.0.2.77 via winbox", 6)
	add("system,info,account", "user mayak-ro logged in from 10.0.0.5 via ssh", 6)
	add("dhcp,warning", "dhcp-lan offering lease 10.1.1.20 for 02:00:00:00:00:01 without success: address conflict", 4)
	add("script,error", "script error: no such item", 3)
	add("script,error", "script error: no such item", 3)

	problems, changes := Digest(DigestInput{Lines: lines, Known: map[string]bool{"10.0.0.5": true}, Expected: []string{"MAYAK-RW"},
		Comments: map[string]string{"ether2": "to switch 3"}, Tunnels: map[string]bool{"wg-hq": true}})
	var got []string
	for _, p := range problems {
		got = append(got, p.Kind+": "+p.Title)
	}
	want := []string{
		"login-failures: 5 failed logins (from 203.0.113.9 ×4, 198.51.100.4 ×1)",
		"flapping: ether2 (to switch 3) went down 3 times",
		"tunnel: tunnel wg-hq did not stay up: down 3 times",
		"conflict: 1 address conflict message(s)",
		"script: a script keeps failing: 2 errors",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if problems[0].Lines[0].Message != "login failure for user root from 198.51.100.4 via winbox" || len(problems[0].Lines) != 5 {
		t.Fatalf("lines, newest first: %+v", problems[0].Lines)
	}
	got = nil
	for _, c := range changes {
		got = append(got, c.Kind+" "+c.Key+": "+c.Title)
	}
	want = []string{
		"changed-by admin: 2 configuration change(s) by admin (via api ×2), not an account expected to change routers",
		"changed-by olga: 1 configuration change(s) by olga (via winbox ×1), not an account expected to change routers",
		"new-source 192.0.2.77: logged in from 192.0.2.77, not seen on this router before (anna ×1)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("changes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if LoginSource("user anna logged in from 192.0.2.77 via winbox") != "192.0.2.77" || LoginSource("anything") != "" {
		t.Fatal("LoginSource")
	}
}
