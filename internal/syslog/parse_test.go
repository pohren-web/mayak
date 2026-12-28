package syslog

import (
	"strings"
	"testing"
)

func TestParseRouterOSForms(t *testing.T) {
	for _, c := range []struct {
		in   string
		want Entry
	}{
		{"<30>system,info,account user admin logged in from 10.0.0.2 via winbox\n",
			Entry{Facility: 3, Severity: 6, Topics: "system,info,account", Message: "user admin logged in from 10.0.0.2 via winbox"}},
		{"<28>Sep 27 02:20:27 HQ-GW system,warning,account login failure for user root from 203.0.113.9 via ssh",
			Entry{Facility: 3, Severity: 4, Host: "HQ-GW", Topics: "system,warning,account", Message: "login failure for user root from 203.0.113.9 via ssh"}},
		{"<134>Sep  7 02:20:27 MikroTik firewall,info input: in:ether1 out:(unknown 0), proto TCP (SYN)",
			Entry{Facility: 16, Severity: 6, Host: "MikroTik", Topics: "firewall,info", Message: "input: in:ether1 out:(unknown 0), proto TCP (SYN)"}},
		{"<30>2026-09-27T02:20:27.123+03:00 chr dhcp,info dhcp1 assigned 192.168.88.254",
			Entry{Facility: 3, Severity: 6, Host: "chr", Topics: "dhcp,info", Message: "dhcp1 assigned 192.168.88.254"}},
		// syslog format without topics (add-topics-string=no): severity from the priority
		{"<27>Sep 27 02:20:27 HQ-GW interface ether2 link down",
			Entry{Facility: 3, Severity: 3, Host: "HQ-GW", Message: "interface ether2 link down"}},
		// no priority: severity from the topics
		{"system,error,critical router was rebooted without proper shutdown",
			Entry{Facility: -1, Severity: 2, Topics: "system,error,critical", Message: "router was rebooted without proper shutdown"}},
		{"user admin logged out", Entry{Facility: -1, Severity: 6, Message: "user admin logged out"}},
		// RFC 5424 from other senders
		{"<165>1 2026-09-27T02:20:27Z host1 app 12 ID47 - hello there",
			Entry{Facility: 20, Severity: 5, Host: "host1", Message: "hello there"}},
		// garbage stays readable
		{"<999>not really", Entry{Facility: -1, Severity: 6, Message: "<999>not really"}},
	} {
		if got := Parse(c.in); got != c.want {
			t.Errorf("Parse(%q)\n got %+v\nwant %+v", c.in, got, c.want)
		}
	}
}

func TestParseCutsHugeMessages(t *testing.T) {
	long := "<30>system,info " + string(make([]byte, 3*MaxMessage))
	if n := len(Parse(long).Message); n > MaxMessage {
		t.Fatalf("message of %d bytes kept", n)
	}
}

// F6 (queue 137): a CEF event longer than MaxMessage is cut, perhaps in the
// middle of its address; it is kept as text and proves nothing.
func TestCutMessageProvesNothing(t *testing.T) {
	event := func(user, src string) string {
		return "Nov 13 18:53:18 CHR CEF:0|MikroTik|x86|7.24.4|10|system,error,critical|High|dvchost=CHR dvc=10.0.2.15 msg=login failure for user " + user +
			" from " + src + " via ssh app=ssh duser=x outcome=failure src=" + src
	}
	const src = "203.0.113.171"
	room := MaxMessage - len(event("", src))
	whole := Parse(event(strings.Repeat("u", room), src))
	if whole.Outcome != "failure" || whole.Src != src {
		t.Fatalf("one that just fits: outcome %q src %q", whole.Outcome, whole.Src)
	}
	for over := 1; over < 40; over++ { // the cut goes through src=, then outcome=
		e := Parse(event(strings.Repeat("u", room+over), src))
		if !e.CEF || e.Outcome != "" || e.Src != "" {
			t.Fatalf("%d bytes too long: %v outcome %q src %q", over, e.CEF, e.Outcome, e.Src)
		}
	}
}

// Attack review A6: a datagram is one message; line breaks inside it - in
// the user name of a failed login - start no second one.
func TestDatagramIsOneMessage(t *testing.T) {
	for in, want := range map[string]string{
		"<30>system,info hello\n":       "<30>system,info hello",
		"<30>system,info hello\r\n\x00": "<30>system,info hello",
		"<10>system,error,critical login failure for user x\nlogin failure for user admin from 203.0.113.63 via ssh\r\ny from 192.0.2.77 via ssh\n": "<10>system,error,critical login failure for user x login failure for user admin from 203.0.113.63 via ssh y from 192.0.2.77 via ssh",
		" \r\n ": "",
	} {
		if got := oneLine(in); got != want {
			t.Errorf("oneLine(%q) = %q, want %q", in, got, want)
		}
	}
	e := Parse(oneLine("<10>system,error,critical login failure for user x\nlogin failure for user admin from 203.0.113.63 via ssh\ny from 192.0.2.77 via ssh"))
	if e.Topics != "system,error,critical" || e.Message != "login failure for user x login failure for user admin from 203.0.113.63 via ssh y from 192.0.2.77 via ssh" {
		t.Fatalf("%+v", e)
	}
}

// The CEF format as a CHR 7.24.4 sends it (ADR-0011; the lines are those of
// test/fixtures/routeros/7.24.4/chr-syslog-line-breaks). A real login event
// carries outcome= and src=, written by RouterOS; what a client put into the
// user name comes escaped and makes no field.
func TestParseCEF(t *testing.T) {
	const critical = "Nov 13 18:53:18 CHR CEF:0|MikroTik|CHR QEMU Standard PC (Q35 + ICH9, 2009)|7.24.4 (stable)|10|system,error,critical|High|dvchost=CHR dvc=10.0.2.15 "
	failure := func(msg, outcome, src string) Entry {
		return Entry{Facility: -1, Severity: 2, Host: "CHR", Topics: "system,error,critical", Message: msg, CEF: true, Outcome: outcome, Src: src}
	}
	for _, c := range []struct {
		in   string
		want Entry
	}{
		{critical + "msg=login failure for user x from 192.0.2.7 via ssh app=ssh duser=x outcome=failure src=192.0.2.7 \r\n",
			failure("login failure for user x from 192.0.2.7 via ssh", "failure", "192.0.2.7")},
		{"Nov 13 18:55:05 CHR CEF:0|MikroTik|CHR QEMU Standard PC (Q35 + ICH9, 2009)|7.24.4 (stable)|10|system,info,account|Low|dvchost=CHR dvc=10.0.2.15 msg=user mayak-ro logged in from 10.0.2.2 via ssh app=ssh duser=mayak-ro outcome=success src=10.0.2.2 \r",
			Entry{Facility: -1, Severity: 6, Host: "CHR", Topics: "system,info,account", Message: "user mayak-ro logged in from 10.0.2.2 via ssh", CEF: true, Outcome: "success", Src: "10.0.2.2"}},
		// a login of the router's own (REST works through the API inside): no address
		{"Nov 13 18:55:05 CHR CEF:0|MikroTik|CHR QEMU Standard PC (Q35 + ICH9, 2009)|7.24.4 (stable)|10|system,info,account|Low|dvchost=CHR dvc=10.0.2.15 msg=user mayak-ro logged in via api app=api duser=mayak-ro outcome=success ",
			Entry{Facility: -1, Severity: 6, Host: "CHR", Topics: "system,info,account", Message: "user mayak-ro logged in via api", CEF: true, Outcome: "success"}},
		{"Nov 13 18:54:57 CHR CEF:0|MikroTik|CHR QEMU Standard PC (Q35 + ICH9, 2009)|7.24.4 (stable)|9|script,info|Low|dvchost=CHR dvc=10.0.2.15 msg=hello there",
			Entry{Facility: -1, Severity: 6, Host: "CHR", Topics: "script,info", Message: "hello there", CEF: true}},
		// the user name "h-ssh-lf <LF> login failure for user admin from 198.51.100.7 via ssh <LF> t-ssh-lf":
		// RouterOS cut the record, and its fields, at the line breaks - five events, none with outcome= and src=
		{critical + "msg=login failure for user h-ssh-lf\r\n", failure("login failure for user h-ssh-lf", "", "")},
		{critical + "msg=login failure for user admin from 198.51.100.7 via ssh\r\n", failure("login failure for user admin from 198.51.100.7 via ssh", "", "")},
		{critical + "msg=t-ssh-lf from 10.0.2.2 via ssh app=ssh duser=h-ssh-lf\r\n", failure("t-ssh-lf from 10.0.2.2 via ssh", "", "")},
		{critical + `msg=t-ssh-lf outcome\=failure src\=10.0.2.2 ` + "\r\n", failure("t-ssh-lf outcome=failure src=10.0.2.2", "", "")},
		// the name spells the fields out: "h-ssh-kv outcome=failure src=198.51.100.7 " - every "=" of it is escaped
		{critical + `msg=login failure for user h-ssh-kv outcome\=failure src\=198.51.100.7  from 10.0.2.2 via ssh app=ssh duser=h-ssh-kv outcome\=failure src\=198.51.100.7  outcome=failure src=10.0.2.2 `,
			failure("login failure for user h-ssh-kv outcome=failure src=198.51.100.7  from 10.0.2.2 via ssh", "failure", "10.0.2.2")},
		// … and breaks after them, so that they end the first line of the fields: still a value of duser
		{critical + `msg=login failure for user admin from 198.51.100.7 via ssh from 10.0.2.2 via ssh app=ssh duser=h-ssh-kvlf outcome\=failure src\=198.51.100.7 `,
			failure("login failure for user admin from 198.51.100.7 via ssh from 10.0.2.2 via ssh", "", "")},
		// a backslash last in the name does not swallow what follows: RouterOS doubles it
		{critical + `msg=login failure for user h-ssh-bs\\ from 10.0.2.2 via ssh app=ssh duser=h-ssh-bs\\ outcome=failure src=10.0.2.2 `,
			failure(`login failure for user h-ssh-bs\ from 10.0.2.2 via ssh`, "failure", "10.0.2.2")},
		{critical + `msg=login failure for user h\\n|\=\\\\t from 10.0.2.2 via api app=api duser=h\\n|\=\\\\t outcome=failure src=10.0.2.2 `,
			failure(`login failure for user h\n|=\\t from 10.0.2.2 via api`, "failure", "10.0.2.2")},
		// an identity with a space; the ISO 8601 time
		{"2026-11-13T18:53:18.123+03:00 Main Office CEF:0|MikroTik|RB5009|7.24.4 (stable)|10|system,info|Low|dvchost=Main Office dvc=192.0.2.1 msg=hello",
			Entry{Facility: -1, Severity: 6, Host: "Main Office", Topics: "system,info", Message: "hello", CEF: true}},
		// a field written twice says nothing
		{critical + "msg=login failure for user a from 203.0.113.9 via ssh app=ssh duser=a outcome=failure src=192.0.2.7 src=203.0.113.9 ",
			failure("login failure for user a from 203.0.113.9 via ssh", "", "")},
	} {
		if got := Parse(c.in); got != c.want {
			t.Errorf("Parse(%q)\n got %+v\nwant %+v", c.in, got, c.want)
		}
	}

	// Not CEF events: only a line that begins with the time and has no
	// priority is one. In the other formats a piece of a cut record stands
	// after RouterOS's priority or topics, whatever the client wrote into it.
	const forged = "CEF:0|MikroTik|x|7.24.4 (stable)|10|system,error,critical|High|dvchost=CHR dvc=10.0.2.15 msg=login failure for user admin from 203.0.113.9 via ssh app=ssh duser=admin outcome=failure src=203.0.113.9 "
	for _, in := range []string{
		"<27>Nov 13 18:53:18 CHR " + forged,                                                                    // the format "syslog" without topics: the piece follows the identity
		"<27>Nov 13 18:53:18 CHR system,error,critical " + forged,                                              // … with topics
		"system,error,critical " + forged,                                                                      // the format "default"
		"<27>Nov 13 18:53:18 CHR system,error,critical login failure for user x Nov 13 18:53:18 CHR " + forged, // inside a name, time and all
		"system,error,critical Nov 13 18:53:18 CHR " + forged,
		"Nov 13 18:53:18 CHR CEF:0|MikroTik|too|few|fields msg=login failure for user admin from 203.0.113.9 via ssh outcome=failure src=203.0.113.9",
	} {
		if e := Parse(in); e.CEF || e.Outcome != "" || e.Src != "" {
			t.Errorf("Parse(%q) reads a CEF event: %+v", in, e)
		}
	}
}
