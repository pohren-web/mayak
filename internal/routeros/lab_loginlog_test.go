//go:build lab

package routeros

import (
	"context"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// The router's own log read back with the read-only account (queue 80), over
// SSH and REST: the failed logins it wrote down itself are found, with their
// source and time; an address a client only named is not - in the text, with
// the fields spelled out, or on a line of its own, where RouterOS cuts the
// record. On the throw-away CHR only.
func TestLabLoginLog(t *testing.T) {
	labAdmin(t)
	env := loadLabEnv(t)
	base := strings.TrimRight(os.Getenv("MAYAK_LAB_CHR_ADMIN"), "/")
	const victim = "198.51.100.7"
	c := New(Config{Addr: env.addr, User: env.user, Password: env.password})
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	overSSH := func() []LoginRecord {
		out, err := c.Run(ctx, LoginLogCommand)
		if err != nil {
			t.Fatal(err)
		}
		list, ok := LoginsFromLines(out)
		if !ok {
			t.Fatalf("not read: %q", out)
		}
		return list
	}
	failures := func(list []LoginRecord) (n int, newest time.Duration) {
		newest = time.Hour
		for _, l := range list {
			if l.Src == netip.MustParseAddr(victim) {
				t.Errorf("taken for a login of the address a client named: %+v", l)
			}
			if !l.Success && l.Src == netip.MustParseAddr("10.0.2.2") {
				n, newest = n+1, min(newest, l.Age)
			}
		}
		return n, newest
	}
	before, _ := failures(overSSH())
	names := []string{
		"plain",
		"x\nlogin failure for user admin from " + victim + " via ssh\ny",
		"x outcome=failure src=" + victim + " ",
		"x\napp=ssh duser=x outcome=failure src=" + victim + " ",
		"x\\ outcome=failure src=" + victim + " \\",
	}
	for _, user := range names {
		req, _ := http.NewRequest("GET", base+"/system/identity", nil)
		req.SetBasicAuth(user, "mayak-probe-wrong")
		if res, err := (&http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{}}).Do(req); err == nil {
			res.Body.Close()
		}
		time.Sleep(4 * time.Second) // RouterOS does not log failures close together
	}
	ssh, age := failures(overSSH())
	if ssh-before < 2 { // the two with a line break are cut and carry no fields
		t.Errorf("%d failed logins of %d found", ssh-before, len(names))
	}
	if age < -2*time.Second || age > 30*time.Second {
		t.Errorf("the newest failure is %s old", age)
	}

	var rows []Record
	var clock Record
	r := NewREST(RESTConfig{BaseURL: base, User: env.user, Password: env.password, Timeout: 30 * time.Second})
	defer r.Close()
	if err := r.Get(ctx, LoginLogPath, &rows); err != nil {
		t.Fatal(err)
	}
	if err := r.Get(ctx, "/system/clock", &clock); err != nil {
		t.Fatal(err)
	}
	list, ok := LoginsFromLog(clock, rows)
	if rest, _ := failures(list); !ok || rest != ssh {
		t.Errorf("over REST %d failures (%v), over SSH %d", rest, ok, ssh)
	}
	own := 0
	for _, l := range list {
		if l.Success && l.User == env.user && l.Via == "ssh" && l.Age < time.Minute {
			own++
		}
	}
	if own == 0 {
		t.Errorf("this test's own login is not in the log: %+v", list)
	}
}
