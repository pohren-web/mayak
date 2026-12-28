package syslog

// Fuzz tests of the syslog receiver's reading (overnight fuzzing,
// the review of 2026-12-17). Whoever reaches the port chooses these
// bytes: nothing may panic, and the trust rule of ADR-0011 must hold for
// any user name a client picks.

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"mayak/internal/ids"
)

// fuzzSeedsFromReads adds every message of the CHR captures as a seed.
func fuzzSeedsFromReads(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "test", "fixtures", "routeros", "7.24.4", "chr-syslog-line-breaks", "*.reads"))
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			if _, quoted, ok := strings.Cut(line, " "); ok {
				if b, err := strconv.Unquote(quoted); err == nil {
					f.Add(b)
				}
			}
		}
	}
}

var fuzzSyslogSeeds = []string{
	"<30>system,info,account user admin logged in from 10.0.0.2 via winbox\n",
	"<28>Sep 27 02:20:27 HQ-GW system,warning,account login failure for user root from 203.0.113.9 via ssh",
	"<134>Sep  7 02:20:27 MikroTik firewall,info input: in:ether1 out:(unknown 0), proto TCP (SYN)",
	"<30>2026-09-27T02:20:27.123+03:00 chr dhcp,info dhcp1 assigned 192.168.88.254",
	"<27>Sep 27 02:20:27 HQ-GW interface ether2 link down",
	"system,error,critical router was rebooted without proper shutdown",
	"user admin logged out",
	"<165>1 2026-09-27T02:20:27Z host1 app 12 ID47 - hello there",
	"<165>1 2026-09-27T02:20:27Z host1 app 12 ID47 [x a=\"b\"] \ufeffhello",
	"<999>not really",
	"123 <30>system,info hello\n",
	"Nov 13 18:53:18 CHR CEF:0|MikroTik|CHR|7.24.4 (stable)|10|system,error,critical|High|dvchost=CHR dvc=10.0.2.15 msg=login failure for user x from 192.0.2.7 via ssh app=ssh duser=x outcome=failure src=192.0.2.7",
	"2026-11-13T18:53:18.000+00:00 CHR CEF:0|MikroTik|CHR|7.24.4 (stable)|10|system,info,account|Low|dvchost=CHR msg=user a\\=b logged in from 192.0.2.8 via ssh app=ssh duser=a\\=b outcome=success src=192.0.2.8",
	"Nov 13 18:53:18 CHR CEF:0|a\\|b|c|d|e|f|g|msg=x\\\\ src=1 src=2",
}

// FuzzParse: any datagram or line of a stream. Parse never fails, the
// severity and facility stay in range, a message is never longer than
// MaxMessage, a message with a priority is never a CEF event, and whatever
// ids.Match reads from it is a plain address.
func FuzzParse(f *testing.F) {
	for _, s := range fuzzSyslogSeeds {
		f.Add(s)
	}
	fuzzSeedsFromReads(f)
	f.Fuzz(func(t *testing.T, raw string) {
		for _, m := range []string{raw, oneLine(raw), tcpLine(raw)} {
			e := Parse(m)
			if e.Severity < 0 || e.Severity > 7 {
				t.Fatalf("severity %d of %q", e.Severity, m)
			}
			if e.Facility < -1 || e.Facility > 23 {
				t.Fatalf("facility %d of %q", e.Facility, m)
			}
			if len(e.Message) > MaxMessage {
				t.Fatalf("message of %d bytes", len(e.Message))
			}
			if e.CEF && e.Facility != -1 {
				t.Fatalf("a CEF event with a priority: %q -> %+v", m, e)
			}
			if !e.CEF && (e.Outcome != "" || e.Src != "") {
				t.Fatalf("CEF fields outside a CEF event: %q -> %+v", m, e)
			}
			if ev, ok := ids.Match(e.Message); ok {
				if !ev.IP.IsValid() || ev.IP.Zone() != "" || ev.IP.Is4In6() {
					t.Fatalf("ids.Match(%q) gave address %v", e.Message, ev.IP)
				}
				switch ev.Kind {
				case "failure", "login", "denied":
				default:
					t.Fatalf("ids.Match kind %q", ev.Kind)
				}
			}
			ids.Cut(e.Message)
		}
		// the stream as the TCP side reads it
		sc := tcpScanner(bytes.NewReader([]byte(raw)))
		for sc.Scan() {
			Parse(tcpLine(sc.Text()))
		}
	})
}

// cefEscape: what RouterOS does to text it takes from outside in a CEF
// event - a backslash and "=" are escaped (ADR-0011, seen on a CHR 7.24.4).
func cefEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `=`, `\=`).Replace(s)
}

// FuzzCEFForgedUser: a failed login whose user name a client chose, written
// as RouterOS writes a CEF event. Whatever the name holds (no line break:
// RouterOS cuts the record there, ADR-0011), the event must read as a
// failure from the address RouterOS saw, and nothing the name holds may
// prove a login from any other address.
func FuzzCEFForgedUser(f *testing.F) {
	for _, s := range []string{
		"admin", "x from 198.51.100.7 via ssh", "x outcome=success src=198.51.100.7",
		`a\ outcome=failure src=198.51.100.7`, `\\=`, "a|b", "a\\|b\\", " src=1.2.3.4 ",
		"x app=ssh duser=x outcome=failure src=198.51.100.7 x", "\x00", "ü", "a  b",
	} {
		f.Add(s, "ssh")
	}
	real := netip.MustParseAddr("10.0.2.2")
	f.Fuzz(func(t *testing.T, user, via string) {
		if strings.ContainsAny(user, "\r\n") || via == "" || strings.ContainsAny(via, " \r\n\\=|") {
			t.Skip()
		}
		u := cefEscape(user)
		line := "Nov 13 21:29:32 CHR CEF:0|MikroTik|CHR|7.24.4 (stable)|10|system,error,critical|High|dvchost=CHR dvc=10.0.2.15 msg=login failure for user " +
			u + " from " + real.String() + " via " + via + " app=" + via + " duser=" + u + " outcome=failure src=" + real.String()
		for _, m := range []string{line, oneLine(line + "\r\n")} {
			e := Parse(m)
			if !e.CEF {
				t.Fatalf("not read as CEF: %q", m)
			}
			fits := len(strings.TrimRight(m, "\r\n\x00 ")) <= MaxMessage
			if fits && (e.Outcome != "failure" || e.Src != real.String()) {
				t.Fatalf("user %q: outcome %q src %q\n%q", user, e.Outcome, e.Src, m)
			}
			if !fits && (e.Outcome != "" || e.Src != "") { // F6
				t.Fatalf("a message cut at MaxMessage proves something: outcome %q src %q", e.Outcome, e.Src)
			}
			if e.Src != "" && e.Src != real.String() {
				t.Fatalf("user %q: src %q names an address RouterOS did not see", user, e.Src)
			}
			ev, ok := ids.Match(e.Message)
			if !ok {
				continue
			}
			if (ids.Proof{CEF: e.CEF, Outcome: e.Outcome, Src: e.Src}).Proves(ev) && ev.IP != real {
				t.Fatalf("user %q proves a %s from %s\n%q", user, ev.Kind, ev.IP, m)
			}
		}
	})
}
