package routeros

// The uplink probe (SPEC M16.3): the router pings a target out of one
// interface. A read with the "test" policy, changes nothing on the router.
// With interface= the router takes a route through that interface when one
// covers the target, else it treats the target as on the link (MikroTik's
// Ping manual, RouterOS 7.26).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// maxPings: more is never asked of a router in one command.
const maxPings = 100

// PingResult: what one ping of several requests found.
type PingResult struct {
	Sent, Received int
	// RTT: the delay of each request in the order sent, NoReply for one that
	// was not answered in time; nil when the router's answer did not tell.
	RTT []time.Duration
	// Min, Avg, Max of the replies; 0 without any.
	Min, Avg, Max time.Duration
}

// NoReply in PingResult.RTT: the request was not answered in time.
const NoReply time.Duration = -1

// Lost: requests without a reply.
func (r PingResult) Lost() int { return r.Sent - r.Received }

// Jitter: the mean difference between the delays of two requests sent one
// after the other and both answered, and how many such pairs there were.
func (r PingResult) Jitter() (mean time.Duration, pairs int) {
	var sum time.Duration
	for i := 1; i < len(r.RTT); i++ {
		if a, b := r.RTT[i-1], r.RTT[i]; a != NoReply && b != NoReply {
			sum += max(a-b, b-a)
			pairs++
		}
	}
	if pairs == 0 {
		return 0, 0
	}
	return sum / time.Duration(pairs), pairs
}

// PingCommand: count requests to target out of iface, every apart. RouterOS
// waits for a reply no longer than that: one that comes later is "timeout"
// (seen on a CHR 7.24.4 with a queue that held the replies back).
func PingCommand(target netip.Addr, iface string, count int, every time.Duration) string {
	return fmt.Sprintf(":put [/ping address=%s interface=%s count=%d interval=%dms]", target, Quote(iface), count, every.Milliseconds())
}

var (
	pingSummary = regexp.MustCompile(`\bsent=(\d+) received=(\d+)`)
	pingTimes   = regexp.MustCompile(`\b(min|avg|max)-rtt=(\S+)`)
	pingRow     = regexp.MustCompile(`^\s*\d+\s+\S`)
)

// ParsePing reads what PingCommand prints. Over SSH that is the ping's own
// table, a summary "sent=N received=M ... avg-rtt=..." and the number of
// replies (RouterOS 7.24, seen on a CHR); without a summary the last line
// that is a number alone is taken. The delays are told only when the rows
// say the same as the summary.
func ParsePing(out string, count int) (PingResult, error) {
	lines := strings.FieldsFunc(out, func(r rune) bool { return r == '\r' || r == '\n' })
	if m := pingSummary.FindAllStringSubmatchIndex(out, -1); len(m) > 0 {
		last := m[len(m)-1]
		var r PingResult
		r.Sent, _ = strconv.Atoi(out[last[2]:last[3]])
		r.Received, _ = strconv.Atoi(out[last[4]:last[5]])
		if r.Received <= r.Sent && r.Sent <= count {
			for _, t := range pingTimes.FindAllStringSubmatch(out[last[0]:], -1) {
				d, err := ParseDuration(t[2])
				if err != nil {
					continue
				}
				switch t[1] {
				case "min":
					r.Min = d
				case "avg":
					r.Avg = d
				case "max":
					r.Max = d
				}
			}
			r.keep(pingRows(lines))
			return r, nil
		}
	}
	for i := len(lines) - 1; i >= 0; i-- {
		s := strings.TrimSpace(lines[i])
		if s == "" {
			continue
		}
		if n, err := strconv.Atoi(s); err == nil && n >= 0 && n <= count {
			return PingResult{Sent: count, Received: n}, nil
		}
		break
	}
	return PingResult{}, fmt.Errorf("ping: unexpected answer %q", firstLine(strings.TrimSpace(out)))
}

// pingRows: the delay in each row of the table, "SEQ HOST SIZE TTL TIME
// STATUS". A row without a time ("timeout") or with a status other than
// "echo reply" (what a router on the way answered) is no reply.
func pingRows(lines []string) []time.Duration {
	var out []time.Duration
	for _, l := range lines {
		if !pingRow.MatchString(l) {
			continue
		}
		f, rtt := strings.Fields(l), NoReply
		for i := 2; i < len(f); i++ {
			d, err := ParseDuration(f[i])
			if err != nil {
				continue
			}
			if status := strings.Join(f[i+1:], " "); status == "" || status == "echo reply" {
				rtt = d
			}
			break
		}
		out = append(out, rtt)
	}
	return out
}

// keep takes the rows' delays when they agree with the counts.
func (r *PingResult) keep(rtt []time.Duration) {
	n := 0
	for _, d := range rtt {
		if d != NoReply {
			n++
		}
	}
	if len(rtt) == r.Sent && n == r.Received {
		r.RTT = rtt
	}
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// ErrNotPing: Ping was asked for something else.
var ErrNotPing = errors.New("rest: only a ping to an address is sent")

// Ping (REST): POST /rest/ping with the address, the interface, the count and
// the interval, and nothing else; the answer is one row a reply, each with the
// running "sent" and "received". The client's other POST is Monitor; every
// write to a router goes its own way (ADR-0005).
func (r *REST) Ping(ctx context.Context, target netip.Addr, iface string, count int, every time.Duration) (PingResult, error) {
	if !target.IsValid() || iface == "" || count < 1 || count > maxPings {
		return PingResult{}, ErrNotPing
	}
	body, err := json.Marshal(map[string]string{"address": target.String(), "interface": iface, "count": strconv.Itoa(count),
		"interval": strconv.FormatInt(every.Milliseconds(), 10) + "ms"})
	if err != nil {
		return PingResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.BaseURL+"/ping", bytes.NewReader(body))
	if err != nil {
		return PingResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	var rows []map[string]any
	if err := r.do(ctx, req, &rows); err != nil {
		return PingResult{}, err
	}
	return PingRows(rows)
}

// PingRows reads the rows REST gives for a ping: a reply is a row in which
// "received" has grown.
func PingRows(rows []map[string]any) (PingResult, error) {
	num := func(v any) (int, bool) {
		switch x := v.(type) {
		case string:
			n, err := strconv.Atoi(x)
			return n, err == nil
		case float64:
			return int(x), true
		}
		return 0, false
	}
	took := func(row map[string]any, k string) (time.Duration, bool) {
		s, _ := row[k].(string)
		d, err := ParseDuration(s)
		return d, err == nil
	}
	var res PingResult
	var rtt []time.Duration
	found := false
	for _, row := range rows {
		s, ok1 := num(row["sent"])
		r, ok2 := num(row["received"])
		if !ok1 || !ok2 {
			continue
		}
		one := NoReply
		if d, ok := took(row, "time"); ok && r > res.Received {
			one = d
		}
		rtt = append(rtt, one)
		res.Sent, res.Received, found = s, r, true
		res.Min, _ = took(row, "min-rtt")
		res.Avg, _ = took(row, "avg-rtt")
		res.Max, _ = took(row, "max-rtt")
	}
	if !found || res.Received < 0 || res.Received > res.Sent {
		return PingResult{}, errors.New("ping: no sent/received in the answer")
	}
	res.keep(rtt)
	return res, nil
}
