//go:build lab

package routeros

// Audit of the router writes (queue 75), on the throw-away CHR only: what
// REST answers to a command that takes longer than a minute, whether the
// command goes on, and how RouterOS words the failures CommandFailed must
// see, over SSH and over REST.
//
//   CHR_GO_RUN=LabWrites CHR_TESTS=none bash scripts/chr/native-chr.sh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLabWrites(t *testing.T) {
	base := strings.TrimRight(os.Getenv("MAYAK_LAB_CHR_ADMIN"), "/")
	env := loadLabEnv(t)
	writer := os.Getenv("MAYAK_LAB_SECOND_USER")
	if base == "" || writer == "" {
		t.Skip("MAYAK_LAB_CHR_ADMIN, MAYAK_LAB_SECOND_USER not set: the throw-away CHR only")
	}
	if u, err := url.Parse(base); err != nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatalf("MAYAK_LAB_CHR_ADMIN %q: a CHR on a loopback address only", base)
	}
	execute := func(user, password, script string) (int, string, time.Duration, error) {
		b, _ := json.Marshal(map[string]string{"script": script, "as-string": ""})
		req, _ := http.NewRequest("POST", base+"/execute", bytes.NewReader(b))
		req.SetBasicAuth(user, password)
		req.Header.Set("Content-Type", "application/json")
		at := time.Now()
		res, err := (&http.Client{Timeout: 3 * time.Minute, Transport: &http.Transport{}}).Do(req)
		if err != nil {
			return 0, "", time.Since(at), err
		}
		defer res.Body.Close()
		out, err := io.ReadAll(res.Body)
		return res.StatusCode, string(out), time.Since(at), err
	}
	c := New(Config{Addr: env.addr, User: writer, Password: env.password})
	defer c.Close()
	for cmd, want := range map[string]bool{ // want: CommandFailed must see a failure
		`:error "boom"`:         true,
		`:put a; :error "boom"`: true,
		"/ip address add address=192.0.2.9/24 interface=nope":   true,
		"/ip address add address=300.1.1.1/24 interface=ether1": true,
		"/no such command":                                 true,
		"/user set admin comment=x":                        true,
		"/system package update check-for-updates":         true,
		"/import file=nothing.rsc":                         true,
		"/import file-name=nothing.rsc":                    true,
		"/ip service set nothing port=1":                   true,
		"/ip service set [find where name=nothing] port=1": false,
		"/ip address remove 99":                            true,
		"/system script run nothing":                       true,
		":put [":                                           true,
		"/interface set ether1 mtu=99999999":               true,
		"/file remove nothing":                             true,
		"/system identity set name=[:nothing]":             true,
		":local a 1; /ip address\nadd address=1":           true,
		"/system backup load name=nothing password=x":      true,
		"/interface bridge add name=mayak-lab-w; /interface bridge add name=mayak-lab-w": true,
		":do {:error x} on-error={:put caught}":                                          false,
		"/system/identity/set name=[/system/identity/get name]":                          false,
		"/ip/service/set telnet port=23":                                                 false,
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		out, err := c.Run(ctx, AsScript(cmd))
		cancel()
		_, bad := CommandFailed(out)
		code, body, _, rerr := execute(writer, env.password, cmd)
		var a struct{ Ret string }
		json.Unmarshal([]byte(body), &a)
		_, rbad := CommandFailed(a.Ret)
		t.Logf("%q\n   ssh  failed=%v err=%v %q\n   rest failed=%v HTTP %d err=%v %q", cmd, bad, err, strings.TrimSpace(out), rbad, code, rerr, body)
		if bad != want || rbad != want {
			t.Errorf("%q: failed over SSH %v, over REST %v, want %v", cmd, bad, rbad, want)
		}
	}
	execute("admin", "", "/interface bridge remove mayak-lab-w")
	// a command of 20 s is answered; one of 70 s is given up at 60 s, after it
	// did a part of its work or while it does the rest (its lines in the log),
	// and other requests are answered meanwhile
	restBase := os.Getenv("MAYAK_LAB_CHR_REST")
	if restBase == "" {
		restBase = "https://127.0.0.1:8443/rest"
	}
	r := NewREST(RESTConfig{BaseURL: restBase, User: writer, Password: env.password, Timeout: 2 * time.Minute})
	defer r.Close()
	if out, err := r.Execute(t.Context(), ":delay 20s; :put done"); err != nil || strings.TrimSpace(out) != "done" {
		t.Errorf("20 s: %q %v", out, err)
	}
	go func() {
		time.Sleep(5 * time.Second)
		at := time.Now()
		// not as env.user: RouterOS keeps a REST session for minutes and logs no
		// second login meanwhile, and the remote-log probe waits for that line
		code, out, _, err := execute("admin", "", ":put meanwhile")
		t.Logf("another request during the long one: HTTP %d %s err=%v after %s", code, out, err, time.Since(at).Round(time.Millisecond))
	}()
	at := time.Now()
	out, err := r.Execute(t.Context(), ":for i from=1 to=7 do={/log info \"mayak-lab-tick $i\"; :delay 10s}; /log info mayak-lab-late")
	t.Logf("70 s: %q %v after %s", out, err, time.Since(at).Round(time.Second))
	if !errors.Is(err, ErrUnfinished) {
		t.Errorf("70 s: %v, want ErrUnfinished", err)
	}
	time.Sleep(15 * time.Second)
	req, _ := http.NewRequest("GET", base+"/log", nil)
	req.SetBasicAuth("admin", "")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var log []map[string]string
	json.NewDecoder(res.Body).Decode(&log)
	late, ticks := false, 0
	for _, l := range log {
		if strings.HasPrefix(l["message"], "mayak-lab-") {
			t.Logf("router's log: %s %s", l["time"], l["message"])
			ticks++
		}
		late = late || l["message"] == "mayak-lab-late"
	}
	// 7.24.4 goes on to the end (8 lines), 7.25.3 stops it at 60 s (6 lines):
	// either way it did something, so "refused" would be wrong
	t.Logf("70 s: %d lines of 8, went on to its end: %v", ticks, late)
	if ticks < 5 {
		t.Errorf("the command given up by REST left %d lines: did it run at all? ErrUnfinished says too much", ticks)
	}
}
