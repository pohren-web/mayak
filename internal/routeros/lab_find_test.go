//go:build lab

package routeros

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// What Mayak removes and changes it names with `find where`: a name the
// router does not have must find nothing. RouterOS 7.25.3 answers `find where
// action="<no such action>"` in /system logging with every rule (seen
// 2026-12-22), so each form Mayak sends is asked here, on the CHR only.
func TestLabFindOfNothing(t *testing.T) {
	ask := labAdmin(t)
	ask(`/ip firewall address-list add list=mayak-lab-a address=203.0.113.1; /ip firewall address-list add list=mayak-lab-b address=203.0.113.2;` +
		`/ipv6 firewall address-list add list=mayak-lab-a address=2001:db8::1/128; /system script add name=mayak-lab-a source=":put 1"`)
	defer ask(`/ip firewall address-list remove [find where list~"^mayak-lab-"]; /ipv6 firewall address-list remove [find where list~"^mayak-lab-"];` +
		`/system script remove [find where name~"^mayak-lab-"]`)
	for _, c := range []struct{ find, want string }{
		// what the blocks and releases of the login watch send
		{`/ip firewall address-list find where list="mayak-lab-a" and address="203.0.113.1"`, "1"},
		{`/ip firewall address-list find where list="mayak-lab-a" and address="203.0.113.2"`, "0"},
		{`/ip firewall address-list find where list="mayak-lab-none" and address="203.0.113.1"`, "0"},
		{`/ip firewall address-list find where list="mayak-lab-a" and address="203.0.113.99"`, "0"},
		{`/ipv6 firewall address-list find where list="mayak-lab-a" and address="2001:db8::1/128"`, "1"},
		{`/ipv6 firewall address-list find where list="mayak-lab-none" and address="2001:db8::1/128"`, "0"},
		{`/ipv6 firewall address-list find where list="mayak-lab-a" and address="2001:db8::9/128"`, "0"},
		// the country list an admin imports by hand
		{`/ip firewall address-list find list=mayak-lab-none`, "0"},
		{`/ipv6 firewall address-list find list=mayak-lab-none`, "0"},
		// services, scripts, accounts, ports
		{`/ip service find where name="mayak-lab-none" and !dynamic`, "0"},
		{`/ip service find where name="ssh" and !dynamic`, "1"},
		{`/system script find where name="mayak-lab-none"`, "0"},
		{`/user find where name="mayak-lab-none"`, "0"},
		{`/interface ethernet find default-name="mayak-lab-none"`, "0"},
	} {
		if got := ask(`:put [:len [` + c.find + `]]`); got != c.want {
			t.Errorf("%s: %s found, want %s", c.find, got, c.want)
		}
	}
	// the form that finds too much, for the record: Mayak never sends it
	t.Logf("logging rules with an action that does not exist: %s of %s", ask(`:put [:len [/system logging find where action="mayak-lab-none"]]`), ask(`:put [:len [/system logging find]]`))
	if left := strings.TrimSpace(ask(`:put [:len [/ip service find]]`)); left == "0" {
		t.Error("no IP services left")
	}
}

// labAdmin: scripts of the CHR's admin (empty password) over REST. The
// throw-away CHR on a loopback address only, else the test is skipped.
func labAdmin(t *testing.T) func(script string) string {
	t.Helper()
	base := strings.TrimRight(os.Getenv("MAYAK_LAB_CHR_ADMIN"), "/")
	if base == "" {
		t.Skip("MAYAK_LAB_CHR_ADMIN not set: the throw-away CHR only")
	}
	if u, err := url.Parse(base); err != nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatalf("MAYAK_LAB_CHR_ADMIN %q: a CHR on a loopback address only", base)
	}
	return func(script string) string {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"script": script, "as-string": ""})
		req, _ := http.NewRequest("POST", base+"/execute", bytes.NewReader(b))
		req.SetBasicAuth("admin", "")
		req.Header.Set("Content-Type", "application/json")
		res, err := (&http.Client{Timeout: time.Minute}).Do(req)
		if err != nil {
			t.Fatalf("%s: %v", script, err)
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		var a struct{ Ret string }
		if res.StatusCode != 200 || json.Unmarshal(out, &a) != nil {
			t.Fatalf("%s: %d %s", script, res.StatusCode, out)
		}
		return strings.TrimSpace(a.Ret)
	}
}
