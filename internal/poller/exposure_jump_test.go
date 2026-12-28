package poller

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"mayak/internal/routeros"
)

// Queue 182: a packet is followed through the chains a rule jumps to, as
// RouterOS does it (test/chr/exposure-jumps.test.js holds the same cases
// against real connections).
// Queue 189: chains that jump to the next one many times over: an answer, and
// soon.
func TestExposureOfManyJumps(t *testing.T) {
	rules := []routeros.Record{{"chain": "input", "action": "jump", "jump-target": "c0"}}
	for i := range 9 {
		for range 9 {
			rules = append(rules, routeros.Record{"chain": fmt.Sprintf("c%d", i), "action": "jump", "jump-target": fmt.Sprintf("c%d", i+1)})
		}
	}
	start := time.Now()
	e := firewallOf([]ConfigTable{{Name: "Raw"}, {Name: "Filter", Rows: rules}, {Name: "Lists"}, {Name: "Members"}}).judge("ssh", 22, "tcp", []string{"ether1"})
	if e.Verdict != "unclear" || !strings.Contains(e.Why, "too many jumps") {
		t.Errorf("%+v", e)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %s", took)
	}
}

// Queue 184: the flags of the packet that opens a connection, and of the ones
// after it.
func TestTCPFlags(t *testing.T) {
	for v, want := range map[string]matched{
		"!fin,!syn,!rst,!ack": no, "fin,syn": no, "fin,rst": no, "syn,rst": no, "fin,!ack": no, "fin,psh,urg,!syn,!rst,!ack": no, "fin,syn,rst,psh,ack,urg": no,
		"syn": yes, "syn,!ack": yes, "!ack": yes, "!fin,syn,!rst,!ack": yes, "!rst": yes,
		"ack": unknown, "!syn": unknown, "rst": unknown, "syn,ack": no, "syn,ece": unknown, "cwr": unknown, "what": unknown,
	} {
		if got := flagsOf(v); got != want {
			t.Errorf("%s: %v, want %v", v, got, want)
		}
	}
}

func TestExposureThroughJumps(t *testing.T) {
	type rec = routeros.Record
	in := func(kv ...string) rec {
		r := rec{"chain": "input"}
		for i := 0; i < len(kv); i += 2 {
			r[kv[i]] = kv[i+1]
		}
		return r
	}
	jump := func(to string, kv ...string) rec {
		return in(append([]string{"action", "jump", "jump-target", to}, kv...)...)
	}
	of := func(chain string, kv ...string) rec { r := in(kv...); r["chain"] = chain; return r }
	drop := in("action", "drop")
	for name, c := range map[string]struct {
		rules []rec
		want  string // the verdict, and what the reason begins with after the uplink
	}{
		"the chain drops":                         {[]rec{jump("a"), of("a", "action", "drop")}, "closed ether1: rule #1 drops it"},
		"the chain accepts, a drop after it":      {[]rec{jump("a"), drop, of("a", "action", "accept", "protocol", "tcp", "dst-port", "22")}, "open from ether1: rule #2 accepts it"},
		"the chain decides nothing":               {[]rec{jump("a"), drop, of("a", "action", "accept", "protocol", "tcp", "dst-port", "80")}, "closed ether1: rule #1 drops it"},
		"an empty chain":                          {[]rec{jump("a"), drop}, "closed ether1: rule #1 drops it"},
		"return, then a drop in the chain":        {[]rec{jump("a"), of("a", "action", "return"), of("a", "action", "drop")}, "open from ether1: no input rule drops it"},
		"return for one network only":             {[]rec{jump("a"), of("a", "action", "return", "src-address", "192.0.2.0/24"), of("a", "action", "drop")}, "closed ether1: rule #2 drops it"},
		"return for all but one network":          {[]rec{jump("a"), of("a", "action", "return", "src-address", "!192.0.2.0/24"), of("a", "action", "drop")}, "open from ether1: no input rule drops it"},
		"return on a condition not understood":    {[]rec{jump("a"), drop, of("a", "action", "return", "time", "8h-17h"), of("a", "action", "accept")}, "unclear from ether1: rule #2 may end the chain here (time=8h-17h)"},
		"return in the input chain itself":        {[]rec{in("action", "return"), drop}, "open from ether1: no input rule drops it"},
		"a jump for another interface":            {[]rec{jump("a", "in-interface", "bridge"), drop, of("a", "action", "accept")}, "closed ether1: rule #1 drops it"},
		"a jump for one network":                  {[]rec{jump("a", "src-address-list", "office"), drop, of("a", "action", "accept")}, "closed ether1: rule #1 drops it"},
		"a jump for all but one network, drops":   {[]rec{jump("a", "src-address-list", "!office"), of("a", "action", "drop")}, "closed ether1: rule #1 drops it"},
		"a jump for all but one network, accepts": {[]rec{jump("a", "src-address-list", "!office"), drop, of("a", "action", "accept")}, "unclear from ether1: rule #0 may accept it (src-address-list=!office)"},
		"a jump not understood, accepts":          {[]rec{jump("a", "time", "8h"), drop, of("a", "action", "accept")}, "unclear from ether1: rule #0 may send it to the chain a, which may accept it (time=8h)"},
		"a jump not understood, drops":            {[]rec{jump("a", "time", "8h"), of("a", "action", "drop")}, "open from ether1: no input rule drops it (the chain accepts what is left); not counted: rule #0 may drop it (time=8h)"},
		"a jump not understood, decides nothing":  {[]rec{jump("a", "time", "8h"), drop, of("a", "action", "drop", "protocol", "udp")}, "closed ether1: rule #1 drops it"},
		"the traps for port scans":                {[]rec{in("action", "drop", "protocol", "tcp", "tcp-flags", "!fin,!syn,!rst,!ack"), in("action", "drop", "protocol", "tcp", "tcp-flags", "fin,syn")}, "open from ether1: no input rule drops it (the chain accepts what is left)"},
		"a drop of the opening packet":            {[]rec{in("action", "drop", "protocol", "tcp", "tcp-flags", "syn,!ack")}, "closed ether1: rule #0 drops it"},
		"a drop of the packets after it":          {[]rec{in("action", "drop", "protocol", "tcp", "tcp-flags", "ack")}, "open from ether1: no input rule drops it (the chain accepts what is left); not counted: rule #0 may drop it (tcp-flags=ack)"},
		"two deep":                                {[]rec{jump("a"), of("a", "action", "jump", "jump-target", "b"), of("b", "action", "drop"), of("a", "action", "accept")}, "closed ether1: rule #2 drops it"},
		"round and round":                         {[]rec{jump("a"), drop, of("a", "action", "jump", "jump-target", "b"), of("b", "action", "jump", "jump-target", "a")}, "unclear from ether1: rule #3: action jump is not followed here"},
		"the port scan drop of another port":      {[]rec{in("action", "drop", "protocol", "tcp", "port", "0")}, "open from ether1: no input rule drops it (the chain accepts what is left)"},
	} {
		e := firewallOf([]ConfigTable{{Name: "Raw"}, {Name: "Filter", Rows: c.rules}, {Name: "Lists"}, {Name: "Members"}}).judge("ssh", 22, "tcp", []string{"ether1"})
		if got := e.Verdict + " " + e.Why; !strings.HasPrefix(got, c.want) || strings.HasSuffix(c.want, "left)") && got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, c.want)
		}
	}
}
