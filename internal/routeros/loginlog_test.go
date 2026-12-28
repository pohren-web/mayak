package routeros

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"
	"time"
)

// The log of a CHR 7.24.4 after logins with forged user names (the names
// carry line breaks, whole "login failure" lines, the fields spelled out):
// only what RouterOS wrote itself counts, all of it from 10.0.2.2.
func TestLoginsOfARealLog(t *testing.T) {
	b, err := os.ReadFile("../../test/fixtures/routeros/7.24.4/chr-syslog-line-breaks/router-log.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []Record
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	got, ok := LoginsFromLog(Record{"date": "2026-11-13", "time": "23:59:59"}, rows)
	if !ok || len(got) < 10 {
		t.Fatalf("%v, %d logins", ok, len(got))
	}
	own := netip.MustParseAddr("10.0.2.2")
	failures, successes := 0, 0
	for _, l := range got {
		if l.Src != own {
			t.Errorf("a login from %s: named by a client only", l.Src)
		}
		if l.Age <= 0 || l.Age > 24*time.Hour {
			t.Errorf("age %s", l.Age)
		}
		if l.Success {
			successes++
		} else {
			failures++
			if l.User != "" {
				t.Errorf("the name of a failed login is kept: %q", l.User)
			}
		}
	}
	if failures == 0 || successes == 0 {
		t.Errorf("%d failures, %d successes", failures, successes)
	}
}

func TestLoginsFromLines(t *testing.T) {
	const clock = `{"date":"2026-12-22","dst-active":false,"gmt-offset":7200,"time":"22:39:26"}` + "\r\n"
	line := func(buffer, at, message, extra string) string {
		b, _ := json.Marshal(map[string]any{".id": "*1", "buffer": buffer, "time": at, "message": message, "extra-info": extra, "topics": []string{"system", "error", "critical"}})
		return string(b) + "\r\n"
	}
	const fail = "login failure for user x from 203.0.113.9 via ssh"
	real := line("memory", "2026-12-22 22:39:16", fail, "app=ssh duser=x outcome=failure src=203.0.113.9 ")
	got, ok := LoginsFromLines(clock + "not json\r\n" + real +
		// what a client can write: escaped, or a cut piece without fields
		line("memory", "2026-12-22 22:39:17", fail, "") +
		line("memory", "2026-12-22 22:39:17", fail, `app=ssh duser=x outcome\=failure src\=198.51.100.7 `) +
		line("memory", "2026-12-22 22:39:17", "y from 203.0.113.9 via ssh", "app=ssh duser=x") +
		line("memory", "2026-12-22 22:39:18", "user a=b logged in from 2001:db8::7 via ssh", `app=ssh duser=a\=b outcome=success src=2001:db8::7 `) +
		line("memory", "2026-12-22 22:39:18", "user ro logged out from 203.0.113.9 via ssh", "app=ssh duser=ro outcome=success src=203.0.113.9 ") +
		line("memory", "sometime", fail, "app=ssh duser=x outcome=failure src=203.0.113.9 ") +
		line("mine", "2026-12-22 22:39:16", fail, "app=ssh duser=x outcome=failure src=203.0.113.9 "))
	if !ok || len(got) != 2 {
		t.Fatalf("%v %+v", ok, got)
	}
	if want := (LoginRecord{Age: 10 * time.Second, Src: netip.MustParseAddr("203.0.113.9"), Via: "ssh"}); got[0] != want {
		t.Errorf("%+v", got[0])
	}
	if want := (LoginRecord{Age: 8 * time.Second, Success: true, User: "a=b", Src: netip.MustParseAddr("2001:db8::7"), Via: "ssh"}); got[1] != want {
		t.Errorf("%+v", got[1])
	}
	for _, bad := range []string{"", real, "bad command name serialize (line 1 column 8)"} {
		if _, ok := LoginsFromLines(bad); ok {
			t.Errorf("no clock, yet read: %q", bad)
		}
	}
}
