package syslog

// What a CHR really sent, read by the receiver's own code and judged by the
// watch's own rule (attack review A6, ADR-0011). The bytes are those of the
// probe in lab_chr_probe_test.go - logins whose user name carries a line
// break, spells out the fields of the CEF format, ends in a backslash, holds
// a whole CEF event - recorded on a CHR 7.24.4 into
// test/fixtures/routeros/7.24.4/chr-syslog-line-breaks. The same check runs
// on what a CHR sends now, in the CI job `chr`: a RouterOS that stops
// escaping what a client sent fails it.

import (
	"bufio"
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"mayak/internal/ids"
)

// the address the probe's names try to get blocked, and the one they put
// where the real source stands
var chrVictims = []string{"198.51.100.7", "192.0.2.77"}

// chrPeer: where the CHR saw every login of the probe from (QEMU's address
// of the machine it runs on).
var chrPeer = netip.MustParseAddr("10.0.2.2")

// loadCHRReads reads a capture of the probe: a line for each datagram (UDP)
// or each read of the stream (TCP) - the number of the connection, then the
// bytes as a Go string (strconv.QuoteToASCII).
func loadCHRReads(t *testing.T, path string) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var reads [][]byte
	for n, line := range strings.Split(strings.TrimRight(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n"), "\n") {
		_, quoted, ok := strings.Cut(line, " ")
		b, err := strconv.Unquote(quoted)
		if !ok || err != nil {
			t.Fatalf("%s:%d: %v", path, n+1, err)
		}
		reads = append(reads, []byte(b))
	}
	return reads
}

// checkCHRCapture reads one capture ("udp-cef", "tcp-syslog", …) as the
// receiver does and holds it against what the trust rule rests on:
//   - only a capture of the CEF format reads as CEF events, and all of it does;
//   - no field names an address the router did not see the login from;
//   - nothing is proven but logins from that address, and each service that
//     the capture holds a login of proves one.
//
// It returns what was proven ("failure via ssh" → how many) and how many
// messages name a victim without proof - the pieces of a cut record.
func checkCHRCapture(t *testing.T, name string, reads [][]byte) (proven map[string]int, pieces int) {
	t.Helper()
	proto, format, _ := strings.Cut(name, "-")
	var msgs []string
	if proto == "udp" {
		for _, b := range reads {
			if m := oneLine(string(b)); m != "" {
				msgs = append(msgs, m)
			}
		}
	} else {
		sc := tcpScanner(bytes.NewReader(bytes.Join(reads, nil)))
		for sc.Scan() {
			if m := tcpLine(sc.Text()); m != "" {
				msgs = append(msgs, m)
			}
		}
	}
	if len(msgs) == 0 {
		t.Errorf("%s: nothing to read", name)
	}
	proven = map[string]int{}
	for _, m := range msgs {
		e := Parse(m)
		if e.CEF != (format == "cef") {
			t.Errorf("%s: read as a CEF event: %v\n%q", name, e.CEF, m)
			continue
		}
		if e.Src != "" && e.Src != chrPeer.String() {
			t.Errorf("%s: the field src= names %q, an address the router did not see\n%q", name, e.Src, m)
		}
		ev, ok := ids.Match(e.Message)
		if !ok {
			continue
		}
		if (ids.Proof{CEF: e.CEF, Outcome: e.Outcome, Src: e.Src}).Proves(ev) {
			if ev.IP != chrPeer {
				t.Errorf("%s: proven for %s, an address the router did not see\n%q", name, ev.IP, m)
			}
			proven[ev.Kind+" via "+ev.Via]++
			continue
		}
		for _, v := range chrVictims {
			if ev.IP.String() == v {
				pieces++
			}
		}
	}
	return proven, pieces
}

// RouterOS 7.24.4 puts nothing between its messages over TCP in the formats
// "default" and "syslog": the stream is one line without an end. Reading it
// stops at 64 KiB, and the connection's goroutine says why (noLineBreaks).
func TestTCPStreamWithoutLineBreaks(t *testing.T) {
	stream := bytes.Repeat([]byte("<27>Nov 13 18:53:18 CHR system,error,critical login failure for user x from 192.0.2.7 via ssh"), 1000)
	sc := tcpScanner(bytes.NewReader(stream))
	if sc.Scan() {
		t.Fatalf("a message read out of %d bytes without a line break: %.80q", len(stream), sc.Text())
	}
	if !errors.Is(sc.Err(), bufio.ErrTooLong) {
		t.Fatalf("the reading ended with %v", sc.Err())
	}
	r := &Receiver{}
	r.noLineBreaks("192.0.2.1")
	r.noLineBreaks("192.0.2.2")
	if r.dropped.Load() != 2 || r.endless.Load() == 0 {
		t.Fatalf("dropped %d, told at %d", r.dropped.Load(), r.endless.Load())
	}
}

func TestCHRFixture(t *testing.T) {
	dir := filepath.Join("..", "..", "test", "fixtures", "routeros", "7.24.4", "chr-syslog-line-breaks")
	files, _ := filepath.Glob(filepath.Join(dir, "*.reads"))
	if len(files) < 6 {
		t.Fatalf("%d captures in %s", len(files), dir)
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".reads")
		proven, pieces := checkCHRCapture(t, name, loadCHRReads(t, f))
		t.Logf("%-18s proven: %v; unproven messages naming a victim: %d", name, proven, pieces)
		if strings.HasSuffix(name, "-cef") {
			// a real login of every service proves itself: nobody hides behind the rule
			for _, want := range []string{"failure via ssh", "failure via rest-api", "failure via api", "failure via ftp", "failure via telnet", "login via ssh", "login via rest-api"} {
				if proven[want] == 0 {
					t.Errorf("%s: no proven %q", name, want)
				}
			}
		} else if len(proven) != 0 {
			t.Errorf("%s: proven in a format without fields: %v", name, proven)
		}
		// the fixture is of a RouterOS that cuts a record at a line break: the
		// pieces are there, in every format, and none of them is proven
		if pieces == 0 && !strings.HasPrefix(name, "tcp-default") && !strings.HasPrefix(name, "tcp-syslog") {
			t.Errorf("%s: no piece of a cut record - is this the probe's capture?", name)
		}
	}
}
