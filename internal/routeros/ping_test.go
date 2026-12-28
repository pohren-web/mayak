package routeros

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

const pingHead = "  SEQ HOST                                     SIZE TTL TIME       STATUS      \r\n"

// What RouterOS 7.24.4 prints over SSH (CHR): the table, the summary over two
// lines, the number. In `late` a queue held the replies back: one came after
// the interval of 100 ms.
const (
	pingGood = pingHead +
		"    0 10.0.2.2                                   56 255 303us     \r\n    1 10.0.2.2                                   56 255 427us     \r\n" +
		"    2 10.0.2.2                                   56 255 283us     \r\n" +
		"    sent=3 received=3 packet-loss=0% min-rtt=283us avg-rtt=337us \r\n   max-rtt=427us \r\n\r\n3\r\n"
	pingLate = pingHead +
		"    0 10.0.2.2                                 1400 255 71ms289us \r\n    1 10.0.2.2                                 1400 255 79ms970us \r\n" +
		"    2 10.0.2.2                                                     timeout     \r\n    3 10.0.2.2                                 1400 255 63ms823us \r\n" +
		"    4 10.0.2.2                                 1400 255 75ms541us \r\n" +
		"    sent=5 received=4 packet-loss=20% min-rtt=63ms823us avg-rtt=72ms655us \r\n   max-rtt=79ms970us \r\n\r\n4\r\n"
	pingSilent = pingHead +
		"    0 10.0.2.99                                                    timeout     \r\n    1 10.0.2.99                                                    timeout     \r\n" +
		"    2 10.0.2.99                                                    timeout     \r\n    sent=3 received=0 packet-loss=100% \r\n\r\n0\r\n"
)

const us, ms = time.Microsecond, time.Millisecond

func TestPingCommand(t *testing.T) {
	got := PingCommand(netip.MustParseAddr("1.1.1.1"), `wan "2" $x`, 10, 500*ms)
	want := `:put [/ping address=1.1.1.1 interface="wan \"2\" \$x" count=10 interval=500ms]`
	if got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

func TestParsePing(t *testing.T) {
	for _, c := range []struct {
		name, out      string
		sent, received int
		rtt            []time.Duration
		avg, max       time.Duration
	}{
		{"answered", pingGood, 3, 3, []time.Duration{303 * us, 427 * us, 283 * us}, 337 * us, 427 * us},
		{"one late", pingLate, 5, 4, []time.Duration{71289 * us, 79970 * us, NoReply, 63823 * us, 75541 * us}, 72655 * us, 79970 * us},
		{"silent", pingSilent, 3, 0, []time.Duration{NoReply, NoReply, NoReply}, 0, 0},
		// a router on the way answers: a time, and a status that says it is no reply
		{"no route", pingHead + "    0 10.0.2.1                  84  64 1ms200us  net unreachable\r\n    1 10.0.2.1   84  64 1ms  TTL exceeded\r\n    sent=2 received=0 packet-loss=100% \r\n0\r\n",
			2, 0, []time.Duration{NoReply, NoReply}, 0, 0},
		{"IPv6", pingHead + "    0 2606:4700:4700::1111                       56  57 12ms   echo reply\r\n    sent=1 received=1 packet-loss=0% min-rtt=12ms avg-rtt=12ms max-rtt=12ms\r\n1\r\n",
			1, 1, []time.Duration{12 * ms}, 12 * ms, 12 * ms},
		// rows that say something else than the summary: the counts hold, the delays are not told
		{"rows cut", "    1 10.0.2.2  56 255 1ms\r\n    sent=3 received=3 packet-loss=0% min-rtt=1ms avg-rtt=1ms max-rtt=2ms\r\n3\r\n", 3, 3, nil, ms, 2 * ms},
		{"a number alone", " 2 \n", 10, 2, nil, 0, 0},
		{"0", "0", 10, 0, nil, 0, 0},
	} {
		r, err := ParsePing(c.out, 10)
		if err != nil || r.Sent != c.sent || r.Received != c.received || !slices.Equal(r.RTT, c.rtt) || r.Avg != c.avg || r.Max != c.max {
			t.Errorf("%s: %+v %v", c.name, r, err)
		}
	}
	for _, bad := range []string{"", "11", "-1", "not enough permissions (9)", "expected end of command (line 1 column 7)", pingHead,
		"    sent=11 received=11 packet-loss=0%\r\n"} {
		if r, err := ParsePing(bad, 10); err == nil {
			t.Errorf("%q read as %+v", bad, r)
		}
	}
}

func TestPingJitter(t *testing.T) {
	r, _ := ParsePing(pingLate, 5) // 8.681 and 11.718 ms; no pair around the lost one
	if j, n := r.Jitter(); n != 2 || j != 10199500*time.Nanosecond || r.Lost() != 1 {
		t.Errorf("%v over %d pairs, %d lost", j, n, r.Lost())
	}
	if j, n := (PingResult{Sent: 3, Received: 3}).Jitter(); n != 0 || j != 0 {
		t.Errorf("delays not told: %v over %d", j, n)
	}
}

func TestPingRows(t *testing.T) {
	// REST, RouterOS 7.24.4 (CHR), a queue holding the replies back
	rows := []map[string]any{
		{"avg-rtt": "72ms699us", "host": "10.0.2.2", "max-rtt": "72ms699us", "min-rtt": "72ms699us", "packet-loss": "0", "received": "1", "sent": "1", "seq": "0", "size": "1400", "time": "72ms699us", "ttl": "255"},
		{"avg-rtt": "82ms718us", "host": "10.0.2.2", "max-rtt": "92ms738us", "min-rtt": "72ms699us", "packet-loss": "0", "received": "2", "sent": "2", "seq": "1", "size": "1400", "time": "92ms738us", "ttl": "255"},
		{"avg-rtt": "82ms718us", "host": "10.0.2.2", "max-rtt": "92ms738us", "min-rtt": "72ms699us", "packet-loss": "33", "received": "2", "sent": "3", "seq": "2", "status": "timeout"},
	}
	r, err := PingRows(rows)
	if err != nil || r.Sent != 3 || r.Received != 2 || !slices.Equal(r.RTT, []time.Duration{72699 * us, 92738 * us, NoReply}) || r.Avg != 82718*us || r.Min != 72699*us {
		t.Fatalf("%+v %v", r, err)
	}
	silent, err := PingRows([]map[string]any{{"host": "10.0.2.99", "packet-loss": "100", "received": "0", "sent": "1", "seq": "0", "status": "timeout"}})
	if err != nil || silent.Sent != 1 || silent.Received != 0 || !slices.Equal(silent.RTT, []time.Duration{NoReply}) {
		t.Fatalf("%+v %v", silent, err)
	}
	// a router on the way answered: a time, but nothing received
	far, err := PingRows([]map[string]any{{"host": "10.0.2.1", "received": "0", "sent": "1", "time": "1ms", "status": "TTL exceeded"}})
	if err != nil || far.Received != 0 || !slices.Equal(far.RTT, []time.Duration{NoReply}) {
		t.Fatalf("%+v %v", far, err)
	}
	if _, err := PingRows(nil); err == nil {
		t.Fatal("an empty answer read")
	}
}
