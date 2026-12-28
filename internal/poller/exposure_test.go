package poller

import (
	"strconv"
	"strings"
	"testing"

	"mayak/internal/routeros"
)

func rules(rs ...routeros.Record) []ConfigTable {
	lists := []routeros.Record{{"name": "WAN"}, {"name": "LAN"}, {"name": "WAN2", "include": "WAN"}}
	members := []routeros.Record{{"list": "WAN", "interface": "ether1"}, {"list": "LAN", "interface": "bridge"}, {"list": "WAN2", "interface": "lte1"}}
	return []ConfigTable{{Name: "Lists", Rows: lists}, {Name: "Members", Rows: members}, {Name: "Filter", Rows: rs}, {Name: "Raw"}}
}

// The defaults of a home router (RouterOS 7 defconf, input chain).
var defconf = []routeros.Record{
	{"chain": "input", "action": "accept", "connection-state": "established,related,untracked", "comment": "defconf: accept established,related,untracked"},
	{"chain": "input", "action": "drop", "connection-state": "invalid"},
	{"chain": "input", "action": "accept", "protocol": "icmp"},
	{"chain": "input", "action": "accept", "dst-address": "127.0.0.1", "comment": "defconf: accept to local loopback (for CAPsMAN)"},
	{"chain": "input", "action": "drop", "in-interface-list": "!LAN", "comment": "defconf: drop all not coming from LAN"},
	{"chain": "forward", "action": "fasttrack-connection", "connection-state": "established,related", "hw-offload": "true"},
}

var services = []OpenPort{{"ssh", 22}, {"winbox", 8291}, {"www", 80}}

// SPEC M16.8: each open service gets closed (with the rule), open or
// unclear - never a guess.
func TestExposure(t *testing.T) {
	with := func(extra ...routeros.Record) []routeros.Record { return append(extra, defconf...) }
	cases := []struct {
		name    string
		uplinks []string
		filter  []routeros.Record
		want    map[string]string // service -> verdict[#rule]
	}{
		{"defconf closes everything", []string{"ether1"}, defconf, map[string]string{"ssh": "closed#4", "winbox": "closed#4", "www": "closed#4"}},
		{"no uplink known", nil, defconf, map[string]string{"ssh": "unknown"}},
		{"no rules", []string{"ether1"}, nil, map[string]string{"ssh": "open", "www": "open"}},
		{"an accept for two ports first", []string{"ether1"}, with(routeros.Record{"chain": "input", "action": "accept", "protocol": "tcp", "dst-port": "22,8000-9000"}),
			map[string]string{"ssh": "open#0", "winbox": "open#0", "www": "closed#5"}},
		{"accept only from a list: still closed", []string{"ether1"}, with(routeros.Record{"chain": "input", "action": "accept", "protocol": "tcp", "dst-port": "22", "src-address-list": "admins"}),
			map[string]string{"ssh": "closed#5"}},
		{"a udp accept is not for tcp", []string{"ether1"}, with(routeros.Record{"chain": "input", "action": "accept", "protocol": "udp", "dst-port": "22"}),
			map[string]string{"ssh": "closed#5"}},
		{"a disabled accept is skipped", []string{"ether1"}, with(routeros.Record{"chain": "input", "action": "accept", "disabled": "true"}),
			map[string]string{"ssh": "closed#5"}},
		{"drop all but a list", []string{"ether1"}, []routeros.Record{{"chain": "input", "action": "drop", "in-interface": "ether1", "src-address-list": "!trusted"}},
			map[string]string{"ssh": "closed#0"}},
		{"a jump to an empty chain comes back", []string{"ether1"}, with(routeros.Record{"chain": "input", "action": "jump", "jump-target": "mine"}),
			map[string]string{"ssh": "closed#5"}},
		{"an accept with a matcher not decided", []string{"ether1"}, with(routeros.Record{"chain": "input", "action": "accept", "protocol": "tcp", "limit": "10,5:packet"}),
			map[string]string{"ssh": "unclear#0"}},
		{"a matcher that excludes beats one not decided", []string{"ether1"}, with(routeros.Record{"chain": "input", "action": "accept", "protocol": "udp", "limit": "10,5:packet"}),
			map[string]string{"ssh": "closed#5"}},
		{"a drop with a matcher not decided is not relied on", []string{"ether1"}, []routeros.Record{{"chain": "input", "action": "drop", "time": "0s-8h,mon"}},
			map[string]string{"ssh": "open"}},
		{"the accept of another interface", []string{"ether1"}, with(routeros.Record{"chain": "input", "action": "accept", "in-interface": "bridge"}),
			map[string]string{"ssh": "closed#5"}},
		{"a second uplink open", []string{"ether1", "lte1"}, []routeros.Record{{"chain": "input", "action": "drop", "in-interface-list": "WAN"}},
			map[string]string{"ssh": "open"}},
		{"a list that includes another", []string{"ether1", "lte1"}, []routeros.Record{{"chain": "input", "action": "drop", "in-interface-list": "WAN2"}},
			map[string]string{"ssh": "closed#0"}},
		{"an unknown list", []string{"ether1"}, []routeros.Record{{"chain": "input", "action": "accept", "in-interface-list": "NOPE"}, {"chain": "input", "action": "drop"}},
			map[string]string{"ssh": "unclear#0"}},
		{"new connections only", []string{"ether1"}, []routeros.Record{{"chain": "input", "action": "drop", "connection-state": "new", "protocol": "tcp", "dst-port": "22"}},
			map[string]string{"ssh": "closed#0", "www": "open"}},
		{"another chain is not input", []string{"ether1"}, []routeros.Record{{"chain": "forward", "action": "drop"}},
			map[string]string{"ssh": "open"}},
	}
	for _, c := range cases {
		got := map[string]Exposure{}
		for _, e := range ExposureOf(services, c.uplinks, rules(c.filter...)) {
			got[e.Service] = e
		}
		for svc, want := range c.want {
			e := got[svc]
			have := e.Verdict
			if e.Rule != nil {
				have += "#" + strconv.Itoa(*e.Rule)
			}
			if have != want {
				t.Errorf("%s: %s is %s (%s), want %s", c.name, svc, have, e.Why, want)
			}
			if e.Why == "" {
				t.Errorf("%s: %s without a reason", c.name, svc)
			}
		}
	}
}

// Read errors are never taken for an open router, nor a filter not read.
func TestExposureNotRead(t *testing.T) {
	if e := ExposureOf(services, []string{"ether1"}, rules(defconf...)[:2]); e[0].Verdict != "unclear" || !strings.Contains(e[0].Why, "Filter") {
		t.Fatalf("no filter table: %+v", e[0])
	}
	tables := rules(defconf...)
	tables[2].Error = "timeout"
	e := ExposureOf(services, []string{"ether1"}, tables)
	if e[0].Verdict != "unclear" || !strings.Contains(e[0].Why, "timeout") {
		t.Fatalf("%+v", e[0])
	}
}

// withRaw: the tables with raw rules, and DNS as given (nil: no such table).
func withRaw(raw, filter []routeros.Record, dns routeros.Record) []ConfigTable {
	tables := rules(filter...)
	tables[3].Rows = raw
	if dns != nil {
		tables = append(tables, ConfigTable{Name: "DNS", Rows: []routeros.Record{dns}})
	}
	return tables
}

// Queue 91: raw prerouting comes before the filter. A drop there closes; a
// notrack there lets the usual "accept established,related,untracked" take a
// stranger's packet; what cannot be decided is said so.
func TestExposureRaw(t *testing.T) {
	open := []routeros.Record{} // a filter without rules
	drop := routeros.Record{"chain": "prerouting", "action": "drop", "in-interface": "ether1", "protocol": "tcp", "dst-port": "22"}
	notrack := routeros.Record{"chain": "prerouting", "action": "notrack", "protocol": "tcp", "dst-port": "22"}
	for _, c := range []struct {
		name   string
		raw    []routeros.Record
		filter []routeros.Record
		want   string
		why    string
	}{
		{"a drop in raw", []routeros.Record{drop}, open, "closed", "ether1: rule #0 in raw drops it"},
		{"a drop in raw after an accept", []routeros.Record{{"chain": "prerouting", "action": "accept", "in-interface-list": "WAN"}, drop}, open, "open", "no input rule"},
		{"a drop in raw that a possible accept precedes", []routeros.Record{{"chain": "prerouting", "action": "accept", "limit": "10,5:packet"}, drop}, open, "unclear", "rule #0 in raw may accept it (limit=10,5:packet)"},
		{"the same, and the filter closes", []routeros.Record{{"chain": "prerouting", "action": "accept", "limit": "10,5:packet"}, drop}, defconf, "closed", "rule #4 drops it"},
		{"a possible accept in raw alone changes nothing", []routeros.Record{{"chain": "prerouting", "action": "accept", "limit": "10,5:packet"}}, open, "open", "no input rule"},
		{"a drop in raw for some sources", []routeros.Record{{"chain": "prerouting", "action": "drop", "src-address-list": "mayak-blocklist"}}, open, "open", "no input rule"},
		{"another chain of raw", []routeros.Record{{"chain": "output", "action": "drop"}}, open, "open", "no input rule"},
		{"a jump in raw to an empty chain", []routeros.Record{{"chain": "prerouting", "action": "jump", "jump-target": "bad"}}, open, "open", "no input rule"},
		{"a drop in raw behind a jump", []routeros.Record{{"chain": "prerouting", "action": "jump", "jump-target": "bad"}, {"chain": "bad", "action": "drop"}}, open, "closed", "rule #1 in raw drops it"},
		{"notrack: the default rule accepts untracked", []routeros.Record{notrack}, defconf, "open", "rule #0 accepts it"},
		{"notrack off", []routeros.Record{{"chain": "prerouting", "action": "notrack", "disabled": "yes"}}, defconf, "closed", "rule #4"},
		{"notrack of another port", []routeros.Record{{"chain": "prerouting", "action": "notrack", "protocol": "tcp", "dst-port": "80"}}, defconf, "closed", "rule #4"},
		{"notrack, perhaps", []routeros.Record{{"chain": "prerouting", "action": "notrack", "packet-size": "0-100"}}, defconf, "unclear", "rule #0 in raw may take it out of connection tracking"},
		{"notrack, perhaps, where it makes no difference", []routeros.Record{{"chain": "prerouting", "action": "notrack", "packet-size": "0-100"}}, []routeros.Record{{"chain": "input", "action": "drop"}}, "closed", "rule #0 drops it"},
		{"notrack behind a jump", []routeros.Record{{"chain": "prerouting", "action": "jump", "jump-target": "x"}, {"chain": "x", "action": "notrack"}}, defconf, "open", "rule #0 accepts it"},
	} {
		e := ExposureOf([]OpenPort{{"ssh", 22}}, []string{"ether1"}, withRaw(c.raw, c.filter, nil))[0]
		if e.Verdict != c.want || !strings.Contains(e.Why, c.why) {
			t.Errorf("%s: %s (%s), want %s (%s)", c.name, e.Verdict, e.Why, c.want, c.why)
		}
		if e.Rule != nil && strings.Contains(e.Why, "raw") {
			t.Errorf("%s: a raw rule given as a rule of the filter", c.name)
		}
	}
	if e := ExposureOf(services, []string{"ether1"}, rules()[:3]); e[0].Verdict != "unclear" || !strings.Contains(e[0].Why, "Raw") {
		t.Errorf("raw not read: %+v", e[0])
	}
}

// Queue 91: the router's own DNS, over UDP and TCP.
func TestDNSExposure(t *testing.T) {
	on := routeros.Record{"allow-remote-requests": "yes", "servers": "192.0.2.53"}
	udp := routeros.Record{"chain": "input", "action": "drop", "protocol": "udp", "dst-port": "53", "in-interface-list": "WAN"}
	tcp := routeros.Record{"chain": "input", "action": "drop", "protocol": "tcp", "dst-port": "53", "in-interface-list": "WAN"}
	for _, c := range []struct {
		name   string
		raw    []routeros.Record
		filter []routeros.Record
		want   string
		why    string
	}{
		{"no rules", nil, nil, "open", "from ether1: no input rule drops it (the chain accepts what is left)"},
		{"the default firewall", nil, defconf, "closed", "ether1: rule #4 drops it"},
		{"udp and tcp dropped", nil, []routeros.Record{udp, tcp}, "closed", "UDP: ether1: rule #0 drops it; TCP: ether1: rule #1 drops it"},
		{"tcp forgotten", nil, []routeros.Record{udp}, "open", "TCP: from ether1: no input rule"},
		{"udp forgotten", nil, []routeros.Record{tcp}, "open", "UDP: from ether1: no input rule"},
		{"one drop for either port", nil, []routeros.Record{{"chain": "input", "action": "drop", "protocol": "udp", "port": "53"}, tcp}, "closed", "UDP"},
		{"an accept by port: the other port may be the stranger's", nil, append([]routeros.Record{{"chain": "input", "action": "accept", "protocol": "udp", "src-port": "53"}}, defconf...), "unclear", "UDP: from ether1: rule #0 may accept it (src-port=53)"},
		{"dropped in raw", []routeros.Record{{"chain": "prerouting", "action": "drop", "protocol": "17", "dst-port": "53", "in-interface": "ether1"}}, []routeros.Record{tcp}, "closed", "UDP: ether1: rule #0 in raw drops it; TCP: ether1: rule #0 drops it"},
		{"all-ppp is not guessed", nil, []routeros.Record{{"chain": "input", "action": "accept", "in-interface": "all-ethernet"}, {"chain": "input", "action": "drop"}}, "unclear", "in-interface=all-ethernet"},
	} {
		e, answers := DNSExposure([]string{"ether1"}, withRaw(c.raw, c.filter, on))
		if !answers || e.Service != "dns" || e.Port != 53 || e.Verdict != c.want || !strings.Contains(e.Why, c.why) {
			t.Errorf("%s: %+v, want %s (%s)", c.name, e, c.want, c.why)
		}
	}
	if e, answers := DNSExposure([]string{"ether1"}, withRaw(nil, nil, routeros.Record{"allow-remote-requests": "false"})); answers {
		t.Errorf("a DNS for the router alone: %+v", e)
	}
	if e, answers := DNSExposure(nil, withRaw(nil, nil, on)); !answers || e.Verdict != "unknown" {
		t.Errorf("no uplink: %+v", e)
	}
	if e, answers := DNSExposure([]string{"ether1"}, withRaw(nil, nil, nil)); !answers || e.Verdict != "unclear" || e.Why != "not read: no DNS table" {
		t.Errorf("DNS not read: %+v", e)
	}
	failed := withRaw(nil, nil, on)
	failed[4].Error = "no answer in time"
	if e, _ := DNSExposure([]string{"ether1"}, failed); e.Verdict != "unclear" || e.Why != "not read: DNS: no answer in time" {
		t.Errorf("DNS not read: %+v", e)
	}
}
